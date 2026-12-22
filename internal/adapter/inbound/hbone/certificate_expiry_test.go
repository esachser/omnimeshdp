// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

// sendAndReceive sends msg to an echo backend and waits for it to return.
func sendAndReceive(conn net.Conn, msg string) error {
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, len(msg)))
	return err
}

// shortLived returns a client configuration for id. X.509 has whole seconds, so the
// certificate ends between lifetime and one second earlier.
func shortLived(t *testing.T, ca *testCA, id string, lifetime time.Duration) (*tls.Config, time.Time) {
	t.Helper()
	now := time.Now()
	expires := now.Add(lifetime).Truncate(time.Second)
	return &tls.Config{
		Certificates:       []tls.Certificate{ca.issue(t, certSpec{uris: []string{id}, notBefore: now.Add(-time.Second), notAfter: expires})},
		NextProtos:         []string{"h2"},
		InsecureSkipVerify: true, //nolint:gosec // only the server's check is under test
	}, expires
}

func openAs(client *hbone.Client, addr string, config *tls.Config) (*hbone.Tunnel, error) {
	return client.OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
		ConnectTimeout: 2 * time.Second, TargetHost: addr, RealDest: "10.0.0.5:8080", NodeServiceID: "payments-1",
		Identity: ordersID, TLSConfig: config, ServerID: nodeID,
	})
}

// echoTunnel opens a tunnel and checks that it carries data.
func echoTunnel(t *testing.T, client *hbone.Client, addr string, config *tls.Config) net.Conn {
	t.Helper()
	tunnel, err := openAs(client, addr, config)
	if err != nil {
		t.Fatalf("open tunnel with valid certificates: %v", err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	conn := tunnel.Conn()
	if err := sendAndReceive(conn, "before"); err != nil {
		t.Fatalf("echo with valid certificates: %v", err)
	}
	return conn
}

// A caller whose certificate expired opens no new tunnels. Its open ones stay, unless the
// setting closes them.
func TestHBONEServer_ExpiredCaller(t *testing.T) {
	for name, disconnect := range map[string]bool{"default": false, "setting on": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ca := newTestCA(t, "mesh CA")
			_, _, bundle := createTestCA(t)
			bundle.AddX509Authority(ca.cert)
			svid := createTestSPIFFEWorkloadSVID(t, ca.cert, ca.key, nodeID)
			serverTLS := tlsconfig.MTLSServerConfig(svid, bundle, tlsconfig.AuthorizeMemberOf(spiffeid.RequireTrustDomainFromString("omnimesh.local")))
			addr, _ := startNegativeServer(t, serverTLS, &recordingHBONEAuthorizer{allowCaller: ordersID}, func(s *hbone.Server) {
				if disconnect {
					s.SetDisconnectExpired(true)
				}
			})
			config, expires := shortLived(t, ca, ordersID, 3*time.Second)
			client := hbone.NewClient()
			conn := echoTunnel(t, client, addr, config)
			time.Sleep(time.Until(expires) + 300*time.Millisecond)
			if err := sendAndReceive(conn, "after"); (err != nil) != disconnect {
				t.Errorf("echo after the certificate expired: error = %v, want closed = %v", err, disconnect)
			}
			if again, err := openAs(client, addr, config); err == nil {
				_ = again.Close()
				t.Error("a new tunnel opened after the certificate expired")
			}
		})
	}
}

// destinations starts receiving agents whose certificates come from one CA.
type destinations struct {
	ca     *testCA
	bundle *x509bundle.Bundle
}

func newDestinations(t *testing.T) *destinations {
	t.Helper()
	ca := newTestCA(t, "mesh CA")
	_, _, bundle := createTestCA(t)
	bundle.AddX509Authority(ca.cert)
	return &destinations{ca: ca, bundle: bundle}
}

// certificate returns one of the destination service, and when it ends.
func (d *destinations) certificate(t *testing.T, lifetime time.Duration) (*tls.Certificate, time.Time) {
	t.Helper()
	now := time.Now()
	expires := now.Add(lifetime).Truncate(time.Second)
	cert := d.ca.issue(t, certSpec{uris: []string{nodeID}, notBefore: now, notAfter: expires})
	return &cert, expires
}

// start starts an agent that presents what certificate returns in each handshake.
func (d *destinations) start(t *testing.T, certificate func() *tls.Certificate) (addr string) {
	t.Helper()
	addr, _ = startNegativeServer(t, &tls.Config{
		GetCertificate:        func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return certificate(), nil },
		ClientAuth:            tls.RequireAnyClientCert,
		VerifyPeerCertificate: tlsconfig.VerifyPeerCertificate(d.bundle, tlsconfig.AuthorizeAny()),
	}, &recordingHBONEAuthorizer{allowCaller: ordersID})
	return addr
}

// caller returns a configuration that is valid for an hour and verifies destinations.
func (d *destinations) caller(t *testing.T) *tls.Config {
	t.Helper()
	svid := createTestSPIFFEWorkloadSVID(t, d.ca.cert, d.ca.key, ordersID)
	config := tlsconfig.MTLSClientConfig(svid, d.bundle, tlsconfig.AuthorizeMemberOf(spiffeid.RequireTrustDomainFromString("omnimesh.local")))
	config.NextProtos = []string{"h2"}
	return config
}

// The calling agent treats a destination in the same way. Its certificate is in the last
// quarter of its life from the start, as when SPIRE does not give the node a new one.
func TestHBONEClient_ExpiredDestination(t *testing.T) {
	for name, disconnect := range map[string]bool{"default": false, "setting on": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDestinations(t)
			now := time.Now()
			expires := now.Add(3 * time.Second).Truncate(time.Second)
			old := d.ca.issue(t, certSpec{uris: []string{nodeID}, notBefore: now.Add(-time.Hour), notAfter: expires})
			addr, config := d.start(t, func() *tls.Certificate { return &old }), d.caller(t)
			client := hbone.NewClient()
			if disconnect {
				client.SetDisconnectExpired(true)
			}
			conn := echoTunnel(t, client, addr, config)
			time.Sleep(time.Until(expires) + 300*time.Millisecond)
			if err := sendAndReceive(conn, "after"); (err != nil) != disconnect {
				t.Errorf("echo after the certificate expired: error = %v, want closed = %v", err, disconnect)
			}
			if again, err := openAs(client, addr, config); err == nil {
				_ = again.Close()
				t.Error("a new tunnel opened to a destination whose certificate expired")
			}
		})
	}
}

// Tunnels opened late in the life of the destination's certificate use a new connection
// with its next certificate, so the end of the first one does not cut them.
func TestHBONEClient_NewTunnelsUseTheNextCertificate(t *testing.T) {
	t.Parallel()
	d := newDestinations(t)
	first, expires := d.certificate(t, 6*time.Second)
	next, _ := d.certificate(t, time.Hour)
	late := expires.Add(-time.Second)
	addr := d.start(t, func() *tls.Certificate {
		if time.Now().Before(late) {
			return first
		}
		return next
	})
	client, config := hbone.NewClient(), d.caller(t)
	client.SetDisconnectExpired(true)
	early := echoTunnel(t, client, addr, config)
	time.Sleep(time.Until(late) + 100*time.Millisecond)
	lateTunnel := echoTunnel(t, client, addr, config)
	if err := sendAndReceive(early, "both"); err != nil {
		t.Errorf("the first tunnel ended before its certificate: %v", err)
	}
	time.Sleep(time.Until(expires) + 300*time.Millisecond)
	if err := sendAndReceive(early, "after"); err == nil {
		t.Error("the first tunnel is still open after its certificate expired")
	}
	if err := sendAndReceive(lateTunnel, "after"); err != nil {
		t.Errorf("the tunnel with the next certificate ended: %v", err)
	}
}
