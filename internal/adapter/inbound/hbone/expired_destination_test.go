// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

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
	cert := d.ca.issue(t, certSpec{uris: []string{nodeID}, notBefore: now.Add(-time.Second), notAfter: expires})
	return &cert, expires
}

// start starts an agent that presents what certificate returns in each handshake.
func (d *destinations) start(t *testing.T, certificate func() *tls.Certificate) (addr string, accepts *atomic.Int32) {
	t.Helper()
	return startNegativeServer(t, &tls.Config{
		GetCertificate:        func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return certificate(), nil },
		ClientAuth:            tls.RequireAnyClientCert,
		VerifyPeerCertificate: tlsconfig.VerifyPeerCertificate(d.bundle, tlsconfig.AuthorizeAny()),
	}, &recordingHBONEAuthorizer{allowCaller: ordersID})
}

// caller returns a configuration that is valid for an hour and verifies destinations.
func (d *destinations) caller(t *testing.T) (*tls.Config, hbone.CurrentTLSConfig) {
	t.Helper()
	svid := createTestSPIFFEWorkloadSVID(t, d.ca.cert, d.ca.key, ordersID)
	config := tlsconfig.MTLSClientConfig(svid, d.bundle, tlsconfig.AuthorizeMemberOf(spiffeid.RequireTrustDomainFromString("omnimesh.local")))
	config.NextProtos = []string{"h2"}
	return config, func(context.Context) (*tls.Config, error) { return config.Clone(), nil }
}

// forwarder passes TCP connections on to the address that target returns.
func forwarder(t *testing.T, target func() string) string {
	t.Helper()
	return forwarderFunc(t, target, func() {})
}

// forwarderFunc is a forwarder that calls ended when a connection ends.
func forwarderFunc(t *testing.T, target func() string, ended func()) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target())
			if err != nil {
				_ = in.Close()
				continue
			}
			var once sync.Once
			end := func() { once.Do(func() { _ = in.Close(); _ = out.Close(); ended() }) }
			go func() { defer end(); _, _ = io.Copy(out, in) }()
			go func() { defer end(); _, _ = io.Copy(in, out) }()
		}
	}()
	return ln.Addr().String()
}

// A destination that gets no new certificate, because its node was banned, loses the open
// connections when its certificate expires. It does not help to forward the renewal to
// another node that runs the same service.
func TestHBONEClient_ClosesConnectionToExpiredDestination(t *testing.T) {
	for _, name := range []string{"no new certificate", "forwards the renewal", "caller without renewals"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDestinations(t)
			old, expires := d.certificate(t, 4*time.Second)
			addr, accepts := d.start(t, func() *tls.Certificate { return old })
			config, current := d.caller(t)
			switch name {
			case "forwards the renewal":
				fresh, _ := d.certificate(t, time.Hour)
				healthy, _ := d.start(t, func() *tls.Certificate { return fresh })
				banned := addr
				var connections atomic.Int32
				addr = forwarder(t, func() string {
					if connections.Add(1) == 1 {
						return banned
					}
					return healthy
				})
			case "caller without renewals":
				current = nil
			}

			client := hbone.NewClient()
			tunnel, err := openAs(client, addr, config, current)
			if err != nil {
				t.Fatalf("open tunnel to a valid destination: %v", err)
			}
			defer tunnel.Close()
			conn := tunnel.Conn()
			if err := sendAndReceive(conn, "before"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Until(expires) + 300*time.Millisecond)
			if err := sendAndReceive(conn, "after"); err == nil {
				t.Error("the open tunnel still sends data to a destination whose certificate expired")
			}
			again, err := openAs(client, addr, config, current)
			if err == nil {
				_ = again.Close()
			}
			// The forwarded connection reaches the healthy node, which may be used.
			if healthy := name == "forwards the renewal"; (err == nil) != healthy {
				t.Errorf("new tunnel afterwards: error = %v", err)
			}
			if n := accepts.Load(); n != 1 {
				t.Errorf("the expired destination got %d tunnels, want 1", n)
			}
		})
	}
}

// A healthy destination keeps the connection through several of its certificates, also
// when a new one comes late. The certificate of the caller does not change meanwhile.
func TestHBONE_RenewsForDestinationCertificate(t *testing.T) {
	t.Parallel()
	d := newDestinations(t)
	const lifetime = 5 * time.Second
	first, expires := d.certificate(t, lifetime)
	late := expires.Add(-800 * time.Millisecond) // after the first attempt to renew
	addr, accepts := d.start(t, func() *tls.Certificate {
		if time.Now().Before(late) {
			return first
		}
		next, _ := d.certificate(t, lifetime)
		return next
	})
	var opened, open atomic.Int32
	config, current := d.caller(t)
	tunnel, err := openAs(hbone.NewClient(), countingForwarder(t, addr, &opened, &open), config, current)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	conn := tunnel.Conn()
	for end := expires.Add(lifetime + time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if err := sendAndReceive(conn, "ping"); err != nil {
			t.Fatalf("the tunnel to a healthy destination ended %v after its first certificate expired: %v", time.Since(expires), err)
		}
	}
	if n := accepts.Load(); n != 1 {
		t.Errorf("backend dialed %d times, want 1: a renewal is not a tunnel", n)
	}
	if n := opened.Load(); n < 3 {
		t.Errorf("%d connections were opened, want one for the tunnel and one for each renewal", n)
	}
	// A renewal may be running right now, but the earlier ones closed their connections.
	if n := open.Load(); n > 2 {
		t.Errorf("%d of %d connections are still open, want only the one of the tunnel", n, opened.Load())
	}
}

// countingForwarder passes TCP connections on to target. opened counts all of them, and
// open those that have not ended.
func countingForwarder(t *testing.T, target string, opened, open *atomic.Int32) string {
	t.Helper()
	return forwarderFunc(t, func() string { opened.Add(1); open.Add(1); return target }, func() { open.Add(-1) })
}

// An agent without renewals proves nothing about its present certificate, so its
// connections end with the one that it showed first. The caller asks it only once.
func TestHBONEClient_ClosesConnectionToAgentWithoutRenewals(t *testing.T) {
	t.Parallel()
	d := newDestinations(t)
	first, expires := d.certificate(t, 3*time.Second)
	addr, asked := oldAgent(t, func() *tls.Certificate {
		if time.Now().Before(expires.Add(-time.Second)) {
			return first
		}
		next, _ := d.certificate(t, time.Hour)
		return next
	})
	config, current := d.caller(t)
	client := hbone.NewClient()
	tunnel, err := openAs(client, addr, config, current)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	conn := tunnel.Conn()
	if err := sendAndReceive(conn, "before"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(expires) + 300*time.Millisecond)
	if err := sendAndReceive(conn, "after"); err == nil {
		t.Error("the tunnel is still open after the certificate of the old agent expired")
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("the old agent was asked %d times, want 1", n)
	}
	again, err := openAs(client, addr, config, current)
	if err != nil {
		t.Fatalf("a new tunnel to the old agent, which has a new certificate: %v", err)
	}
	_ = again.Close()
}
