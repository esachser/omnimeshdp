// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/application/authz"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

// testCA is a certificate authority for negative tests. Unlike createTestCA it can
// issue certificates that are expired, carry no SPIFFE ID or carry several.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return &testCA{cert: cert, key: key}
}

// certSpec describes a leaf certificate. Zero times mean valid from an hour ago to
// an hour from now.
type certSpec struct {
	uris      []string
	notBefore time.Time
	notAfter  time.Time
}

func (ca *testCA) issue(t *testing.T, spec certSpec) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if spec.notBefore.IsZero() {
		spec.notBefore = time.Now().Add(-time.Hour)
	}
	if spec.notAfter.IsZero() {
		spec.notAfter = time.Now().Add(time.Hour)
	}
	var uris []*url.URL
	for _, raw := range spec.uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse URI %q: %v", raw, err)
		}
		uris = append(uris, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "negative test"},
		URIs:                  uris,
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// countingBackend is a TCP echo backend that counts the connections it accepts.
func countingBackend(t *testing.T) (port int, accepts *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepts = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, accepts
}

// startNegativeServer starts an HBONE server with one service, payments-1, in front
// of a counting backend.
func startNegativeServer(t *testing.T, serverTLS *tls.Config, authorizer interface {
	AuthorizeConnection(context.Context, model.AuthzRequest) model.AuthzDecision
	AuthorizeHTTP(context.Context, model.AuthzRequest) model.AuthzDecision
	RecheckConnection(context.Context, model.AuthzRequest, model.AuthzDecision) model.AuthzDecision
}, configure ...func(*hbone.Server)) (addr string, accepts *atomic.Int32) {
	t.Helper()
	backendPort, accepts := countingBackend(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hbone: %v", err)
	}
	var srv *hbone.Server
	if serverTLS != nil {
		srv = hbone.NewServer(ln.Addr().String(), serverTLS)
	} else {
		srv = hbone.NewServer(ln.Addr().String())
	}
	srv.SetServices([]model.NodeServiceInfo{
		{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: backendPort},
	})
	srv.SetAuthorizer(authorizer)
	for _, set := range configure {
		set(srv)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String(), accepts
}

func openPayments(addr, identity string, clientTLS *tls.Config) error {
	tun, err := hbone.NewClient().OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
		ConnectTimeout: 2 * time.Second,
		TargetHost:     addr,
		RealDest:       "10.0.0.5:8080",
		NodeServiceID:  "payments-1",
		Identity:       identity,
		TLSConfig:      clientTLS,
		ServerID:       nodeID,
	})
	if err == nil {
		_ = tun.Close()
	}
	return err
}

const (
	ordersID = "spiffe://omnimesh.local/ns/prod/sa/orders"
	nodeID   = "spiffe://omnimesh.local/ns/omnimesh-system/sa/node-b"
)

// The server refuses callers whose certificate is not a valid SVID of its trust
// domain, during the TLS handshake: the authorizer is never asked and nothing is
// dialed, even though the authorizer would allow the identity the caller claims.
func TestHBONEServer_RefusesInvalidCallerCertificates(t *testing.T) {
	td := spiffeid.RequireTrustDomainFromString("omnimesh.local")
	meshCA := newTestCA(t, "mesh CA")
	rogueCA := newTestCA(t, "rogue CA")
	_, _, bundle := createTestCA(t)
	bundle.AddX509Authority(meshCA.cert)
	serverSVID := createTestSPIFFEWorkloadSVID(t, meshCA.cert, meshCA.key, nodeID)
	serverTLS := tlsconfig.MTLSServerConfig(serverSVID, bundle, tlsconfig.AuthorizeMemberOf(td))

	now := time.Now()
	tests := []struct {
		name    string
		ca      *testCA
		spec    certSpec
		wantErr bool
	}{
		{"valid SVID (control)", meshCA, certSpec{uris: []string{ordersID}}, false},
		{"expired certificate", meshCA, certSpec{uris: []string{ordersID}, notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Minute)}, true},
		{"certificate not valid yet", meshCA, certSpec{uris: []string{ordersID}, notBefore: now.Add(time.Hour), notAfter: now.Add(2 * time.Hour)}, true},
		{"foreign trust domain", rogueCA, certSpec{uris: []string{"spiffe://evil.local/ns/prod/sa/orders"}}, true},
		{"own trust domain signed by an unknown CA", rogueCA, certSpec{uris: []string{ordersID}}, true},
		{"no SPIFFE ID", meshCA, certSpec{}, true},
		{"non-SPIFFE URI", meshCA, certSpec{uris: []string{"https://omnimesh.local/orders"}}, true},
		{"two SPIFFE IDs", meshCA, certSpec{uris: []string{ordersID, "spiffe://omnimesh.local/ns/prod/sa/admin"}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authorizer := &recordingHBONEAuthorizer{allowCaller: ordersID}
			addr, accepts := startNegativeServer(t, serverTLS.Clone(), authorizer)
			clientTLS := &tls.Config{
				Certificates: []tls.Certificate{tt.ca.issue(t, tt.spec)},
				// Only the server's check of the caller is under test here.
				InsecureSkipVerify: true, //nolint:gosec // test client
			}

			err := openPayments(addr, ordersID, clientTLS)
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("valid caller refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("tunnel opened, want the handshake to be refused")
			}
			if errors.Is(err, domain.ErrForbidden) {
				t.Fatalf("refused by the authorizer (%v), want the TLS handshake to refuse it", err)
			}
			if n := authorizer.calls.Load(); n != 0 {
				t.Errorf("authorizer called %d times, want 0", n)
			}
			if n := accepts.Load(); n != 0 {
				t.Errorf("backend dialed %d times, want 0", n)
			}
		})
	}
}

// The client refuses a server whose certificate is not a valid SVID of its trust
// domain, so nothing is sent to it. Which node of the trust domain it is, is not
// checked yet (E04-3).
func TestHBONEClient_RefusesInvalidServerCertificates(t *testing.T) {
	td := spiffeid.RequireTrustDomainFromString("omnimesh.local")
	caCert, caKey, bundle := createTestCA(t)
	meshCA := &testCA{cert: caCert, key: caKey}
	rogueCA := newTestCA(t, "rogue CA")
	callerSVID := createTestSPIFFEWorkloadSVID(t, caCert, caKey, ordersID)
	clientTLS := tlsconfig.MTLSClientConfig(callerSVID, bundle, tlsconfig.AuthorizeMemberOf(td))

	now := time.Now()
	tests := []struct {
		name string
		ca   *testCA
		spec certSpec
	}{
		{"expired certificate", meshCA, certSpec{uris: []string{nodeID}, notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Minute)}},
		{"foreign trust domain", rogueCA, certSpec{uris: []string{"spiffe://evil.local/ns/omnimesh-system/sa/node-b"}}},
		{"own trust domain signed by an unknown CA", rogueCA, certSpec{uris: []string{nodeID}}},
		{"no SPIFFE ID", meshCA, certSpec{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authorizer := &recordingHBONEAuthorizer{allowCaller: ordersID}
			serverTLS := &tls.Config{
				Certificates: []tls.Certificate{tt.ca.issue(t, tt.spec)},
				ClientAuth:   tls.RequireAnyClientCert,
			}
			addr, accepts := startNegativeServer(t, serverTLS, authorizer)

			if err := openPayments(addr, ordersID, clientTLS.Clone()); err == nil {
				t.Fatal("tunnel opened, want the client to refuse the server")
			}
			if n := authorizer.calls.Load(); n != 0 {
				t.Errorf("server got %d requests, want 0", n)
			}
			if n := accepts.Load(); n != 0 {
				t.Errorf("backend dialed %d times, want 0", n)
			}
		})
	}
}

// Without TLS (the development mode), the identity comes from a header anyone can
// write, so it is marked unverified and the engine denies it in strict mode.
func TestHBONEServer_PlainTextHeaderIdentityIsUnverified(t *testing.T) {
	recorder := &recordingHBONEAuthorizer{allowCaller: ordersID}
	addr, accepts := startNegativeServer(t, nil, recorder)
	if err := openPayments(addr, ordersID, nil); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("err = %v, want ErrForbidden", err)
	}
	req := recorder.lastRequest()
	if req.CallerIdentity != ordersID || req.CallerVerified {
		t.Errorf("caller = %q, verified %v; want %q, unverified", req.CallerIdentity, req.CallerVerified, ordersID)
	}

	engine, err := authz.NewEngine(model.AuthorizationConfig{
		Mode: "strict", NamespaceDefaultIsolation: "strict",
		LocalPolicies: []model.LocalAuthzPolicy{{
			Name: "allow-orders", Namespace: "prod", Action: "allow",
			Source:      model.AuthzSelector{Namespace: "prod", Name: "orders"},
			Destination: model.AuthzSelector{Namespace: "prod", Name: "payments"},
		}},
	}, authz.WithTrustDomain("omnimesh.local"))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	addr, engineAccepts := startNegativeServer(t, nil, engine)
	if err := openPayments(addr, ordersID, nil); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("with the strict engine, err = %v, want ErrForbidden", err)
	}
	if n := accepts.Load() + engineAccepts.Load(); n != 0 {
		t.Errorf("backend dialed %d times, want 0", n)
	}
}
