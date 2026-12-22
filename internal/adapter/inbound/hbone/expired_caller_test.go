// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

const (
	renewalPath   = "/omnimesh/v1/connection-renewal"
	renewalHeader = "x-omnimesh-connection-secret"
	renewalLabel  = "EXPORTER-omnimesh-connection-renewal"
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

// renewalServer starts a receiving agent that trusts certificates of the returned CA.
func renewalServer(t *testing.T) (addr string, meshCA *testCA, accepts *atomic.Int32) {
	t.Helper()
	meshCA = newTestCA(t, "mesh CA")
	_, _, bundle := createTestCA(t)
	bundle.AddX509Authority(meshCA.cert)
	serverSVID := createTestSPIFFEWorkloadSVID(t, meshCA.cert, meshCA.key, nodeID)
	serverTLS := tlsconfig.MTLSServerConfig(serverSVID, bundle, tlsconfig.AuthorizeMemberOf(spiffeid.RequireTrustDomainFromString("omnimesh.local")))
	addr, accepts = startNegativeServer(t, serverTLS, &recordingHBONEAuthorizer{allowCaller: ordersID})
	return addr, meshCA, accepts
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

func openAs(client *hbone.Client, addr string, config *tls.Config, current hbone.CurrentTLSConfig) (*hbone.Tunnel, error) {
	return client.OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
		ConnectTimeout: 2 * time.Second, TargetHost: addr, RealDest: "10.0.0.5:8080", NodeServiceID: "payments-1",
		Identity: ordersID, TLSConfig: config, ServerID: nodeID, CurrentTLSConfig: current,
	})
}

// A caller that gets no new certificate, because its node was banned, or an agent that
// does not renew connections, is cut when its certificate expires: its open tunnels end
// and it opens no others on the connection.
func TestHBONEServer_ClosesConnectionOfExpiredCaller(t *testing.T) {
	tests := []struct {
		name    string
		current func(config *tls.Config) hbone.CurrentTLSConfig
	}{
		{"agent without renewals", func(*tls.Config) hbone.CurrentTLSConfig { return nil }},
		{"no new certificate", func(config *tls.Config) hbone.CurrentTLSConfig {
			return func(context.Context) (*tls.Config, error) { return config, nil }
		}},
		{"SPIRE refuses", func(*tls.Config) hbone.CurrentTLSConfig {
			return func(context.Context) (*tls.Config, error) { return nil, errors.New("no identity issued") }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			addr, meshCA, accepts := renewalServer(t)
			config, expires := shortLived(t, meshCA, ordersID, 3*time.Second)
			client := hbone.NewClient()
			tunnel, err := openAs(client, addr, config, tt.current(config))
			if err != nil {
				t.Fatalf("open tunnel with a valid certificate: %v", err)
			}
			defer tunnel.Close()
			conn := tunnel.Conn()
			if err := sendAndReceive(conn, "before"); err != nil {
				t.Fatalf("echo before expiry: %v", err)
			}
			time.Sleep(time.Until(expires) + 300*time.Millisecond)
			if err := sendAndReceive(conn, "after"); err == nil {
				t.Error("the open tunnel still carries data after the certificate expired")
			}
			if again, err := openAs(client, addr, config, nil); err == nil {
				_ = again.Close()
				t.Error("a new tunnel opened after the certificate expired")
			}
			if n := accepts.Load(); n != 1 {
				t.Errorf("backend dialed %d times, want 1", n)
			}
		})
	}
}

// A healthy caller keeps its tunnel through several certificates, also when the process
// that opened the first tunnel ended and when the new certificate comes late.
func TestHBONE_RenewsOpenConnections(t *testing.T) {
	t.Parallel()
	addr, meshCA, accepts := renewalServer(t)
	const lifetime = 5 * time.Second
	first, expires := shortLived(t, meshCA, ordersID, lifetime)

	var mu sync.Mutex
	var issued []*tls.Config
	late := true
	current := func(context.Context) (*tls.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		if late {
			late = false
			return first, nil // SPIRE has not replaced it yet
		}
		next, _ := shortLived(t, meshCA, ordersID, lifetime)
		issued = append(issued, next)
		return next, nil
	}
	ended := func(context.Context) (*tls.Config, error) { return nil, errors.New("the process ended") }

	client := hbone.NewClient()
	other, err := openAs(client, addr, first, ended)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tunnel, err := openAs(client, addr, first, current)
	if err != nil {
		t.Fatal(err)
	}
	conn := tunnel.Conn()
	for end := expires.Add(lifetime + time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if err := sendAndReceive(conn, "ping"); err != nil {
			t.Fatalf("the tunnel of a healthy caller ended %v after its first certificate expired: %v", time.Since(expires), err)
		}
	}
	if n := accepts.Load(); n != 2 {
		t.Errorf("backend dialed %d times, want 2: a renewal is not a tunnel", n)
	}

	// Without tunnels, nothing is renewed any more.
	_ = tunnel.Close()
	_ = other.Close()
	mu.Lock()
	before := len(issued)
	mu.Unlock()
	if before < 2 {
		t.Errorf("%d certificates were used, want at least 2", before)
	}
	time.Sleep(lifetime)
	mu.Lock()
	defer mu.Unlock()
	if len(issued) != before {
		t.Error("a connection without tunnels is still renewed")
	}
}

// rawAgent is one connection to the receiving agent, with its secret.
type rawAgent struct {
	client *http.Client
	addr   string
	secret string
	proof  string // of the node, sent when it is set
}

func newRawAgent(t *testing.T, addr string, config *tls.Config) *rawAgent {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	state := conn.ConnectionState()
	secret, err := state.ExportKeyingMaterial(renewalLabel, nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	var used atomic.Bool
	transport := &http.Transport{Protocols: protocols, ForceAttemptHTTP2: true, DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		if used.Swap(true) {
			return nil, errors.New("the connection was closed")
		}
		return conn, nil
	}}
	return &rawAgent{client: &http.Client{Transport: transport, Timeout: 5 * time.Second}, addr: addr, secret: base64.RawURLEncoding.EncodeToString(secret)}
}

// renew sends secret and returns the HTTP status, or 0 when the connection is closed.
func (a *rawAgent) renew(t *testing.T, secret string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://"+a.addr+renewalPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(renewalHeader, secret)
	if a.proof != "" {
		req.Header.Set(hbone.HeaderNodeProof, a.proof)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Only the caller itself renews a connection, and only with a certificate that is newer.
func TestHBONEServer_RefusesForeignRenewals(t *testing.T) {
	t.Parallel()
	addr, meshCA, _ := renewalServer(t)
	const billingID = "spiffe://omnimesh.local/ns/prod/sa/billing"
	longLived := func(id string) *tls.Config {
		config, _ := shortLived(t, meshCA, id, time.Hour)
		return config
	}
	short, expires := shortLived(t, meshCA, ordersID, 4*time.Second)
	victim, sibling := newRawAgent(t, addr, short), newRawAgent(t, addr, short)
	healthy := newRawAgent(t, addr, short)
	// The first request makes each connection known. An unknown secret renews nothing.
	for _, agent := range []*rawAgent{victim, sibling, healthy} {
		if got := agent.renew(t, "unknown"); got != http.StatusNotFound {
			t.Fatalf("unknown secret: status %d, want 404", got)
		}
	}
	if got := newRawAgent(t, addr, longLived(billingID)).renew(t, victim.secret); got != http.StatusNotFound {
		t.Errorf("another service with a stolen secret: status %d, want 404", got)
	}
	// Two connections with one certificate may name each other, but gain no time.
	if got := sibling.renew(t, victim.secret); got != http.StatusNoContent {
		t.Errorf("same certificate: status %d, want 204", got)
	}
	victim.renew(t, sibling.secret)
	owner := newRawAgent(t, addr, longLived(ordersID))
	if got := owner.renew(t, healthy.secret); got != http.StatusNoContent {
		t.Errorf("the caller with a new certificate: status %d, want 204", got)
	}

	time.Sleep(time.Until(expires) - 500*time.Millisecond)
	if got := healthy.renew(t, victim.secret); got != http.StatusNoContent {
		t.Errorf("before expiry: status %d, want 204", got)
	}
	time.Sleep(time.Until(expires) + 300*time.Millisecond)
	// healthy is still open, but its own certificate expired, so it proves nothing.
	if got := healthy.renew(t, healthy.secret); got != http.StatusNotFound {
		t.Errorf("renewal with an expired certificate: status %d, want 404 on an open connection", got)
	}
	for name, agent := range map[string]*rawAgent{"victim": victim, "sibling": sibling} {
		if got := agent.renew(t, agent.secret); got != 0 {
			t.Errorf("%s: status %d after its certificate expired, want a closed connection", name, got)
		}
	}
	if got := owner.renew(t, victim.secret); got != http.StatusNotFound {
		t.Errorf("a closed connection was renewed: status %d", got)
	}
}

// oldAgent starts a receiving agent of an earlier version, which answers 405 to a renewal
// and never closes a connection. It is an echo server that counts the renewals.
func oldAgent(t *testing.T, certificate func() *tls.Certificate) (addr string, asked *atomic.Int32) {
	t.Helper()
	asked = new(atomic.Int32)
	old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			asked.Add(1)
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		buffer := make([]byte, 64)
		for {
			n, err := r.Body.Read(buffer)
			if err != nil {
				return
			}
			_, _ = w.Write(buffer[:n])
			_ = http.NewResponseController(w).Flush()
		}
	}))
	old.EnableHTTP2 = true
	old.TLS = &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return certificate(), nil },
		ClientAuth:     tls.RequireAnyClientCert,
		NextProtos:     []string{"h2"},
	}
	old.StartTLS()
	t.Cleanup(old.Close)
	return old.Listener.Addr().String(), asked
}

// The caller asks an agent of an earlier version once. The tunnel goes on for as long as
// the certificate of that agent is valid.
func TestHBONEClient_ReceiverWithoutRenewals(t *testing.T) {
	t.Parallel()
	meshCA := newTestCA(t, "mesh CA")
	certificate := meshCA.issue(t, certSpec{uris: []string{nodeID}})
	addr, asked := oldAgent(t, func() *tls.Certificate { return &certificate })

	config, expires := shortLived(t, meshCA, ordersID, 3*time.Second)
	tunnel, err := openAs(hbone.NewClient(), addr, config, func(context.Context) (*tls.Config, error) {
		next, _ := shortLived(t, meshCA, ordersID, time.Hour)
		return next, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	conn := tunnel.Conn()
	if err := sendAndReceive(conn, "before"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(expires) + 300*time.Millisecond)
	if err := sendAndReceive(conn, "after"); err != nil {
		t.Errorf("tunnel to an old receiving agent ended: %v", err)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("the old agent was asked %d times, want 1", n)
	}
}
