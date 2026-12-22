// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// countingListener counts the connections that it accepts.
type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// identityAuthorizer allows every connection and counts those whose verified
// identity differs from the service that they ask for.
type identityAuthorizer struct {
	recordingHBONEAuthorizer
	want       map[string]string // service name to the identity expected to call it
	mismatches atomic.Int32
}

func (a *identityAuthorizer) RecheckConnection(ctx context.Context, req model.AuthzRequest, _ model.AuthzDecision) model.AuthzDecision {
	return a.AuthorizeConnection(ctx, req)
}

func (a *identityAuthorizer) AuthorizeConnection(_ context.Context, req model.AuthzRequest) model.AuthzDecision {
	if !req.CallerVerified || req.CallerIdentity != a.want[req.DestServiceName] {
		a.mismatches.Add(1)
	}
	return model.AuthzDecision{Allowed: true, Reason: model.AuthzReasonExplicitAllow}
}

// startBackend serves every accepted connection with handle and returns the port.
func startBackend(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func echo(conn net.Conn) {
	defer conn.Close()
	_, _ = io.Copy(conn, conn)
}

// startTLSServer runs an HBONE server with mTLS and returns its listener.
func startTLSServer(t *testing.T, svid *x509svid.SVID, bundle *x509bundle.Bundle, services []model.NodeServiceInfo, authorizer *identityAuthorizer) *countingListener {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hbone: %v", err)
	}
	ln := &countingListener{Listener: inner}
	srv := hbone.NewServer(inner.Addr().String(), tlsconfig.MTLSServerConfig(svid, bundle, tlsconfig.AuthorizeAny()))
	srv.SetServices(services)
	if authorizer != nil {
		srv.SetAuthorizer(authorizer)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln
}

// openTunnel opens a tunnel with a new TLS configuration, as the agent does for
// each intercepted connection.
func openTunnel(ctx context.Context, client *hbone.Client, host, serviceID string, svid *x509svid.SVID, bundle *x509bundle.Bundle) (net.Conn, error) {
	tunnel, err := client.OpenTunnelWithOptions(ctx, hbone.TunnelOptions{
		ConnectTimeout: 5 * time.Second,
		TargetHost:     host,
		RealDest:       "10.0.0.5:8080",
		NodeServiceID:  serviceID,
		Identity:       svid.ID.String(),
		TLSConfig:      tlsconfig.MTLSClientConfig(svid, bundle, tlsconfig.AuthorizeAny()),
		ServerID:       testServerID,
	})
	if err != nil {
		return nil, err
	}
	return tunnel.Conn(), nil
}

// checkEcho writes a message and reads it back.
func checkEcho(conn net.Conn, message string) error {
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte(message)); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	got := make([]byte, len(message))
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if string(got) != message {
		return fmt.Errorf("got %q, want %q", got, message)
	}
	return nil
}

func testSVID(t *testing.T, id string) (func(string) *x509svid.SVID, *x509svid.SVID, *x509bundle.Bundle) {
	t.Helper()
	caCert, caKey, bundle := createTestCA(t)
	issue := func(id string) *x509svid.SVID { return createTestSPIFFEWorkloadSVID(t, caCert, caKey, id) }
	return issue, issue(id), bundle
}

const testServerID = "spiffe://omnimesh.local/ns/omnimesh-system/sa/node-b"

func TestClient_ReusesConnectionPerCertificate(t *testing.T) {
	issue, serverSVID, bundle := testSVID(t, testServerID)
	port := startBackend(t, echo)
	ln := startTLSServer(t, serverSVID, bundle, []model.NodeServiceInfo{
		{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: port},
	}, nil)
	host := ln.Addr().String()
	client := hbone.NewClient()

	open := func(svid *x509svid.SVID) {
		t.Helper()
		conn, err := openTunnel(context.Background(), client, host, "payments-1", svid, bundle)
		if err != nil {
			t.Fatalf("open tunnel: %v", err)
		}
		defer conn.Close()
		if err := checkEcho(conn, "hello"); err != nil {
			t.Fatalf("echo: %v", err)
		}
	}

	first := issue("spiffe://omnimesh.local/ns/prod/sa/orders")
	for range 10 {
		open(first)
	}
	if got := ln.accepted.Load(); got != 1 {
		t.Errorf("10 tunnels with one certificate used %d connections, want 1", got)
	}

	// A renewed certificate has the same identity, but must not use the old connection.
	renewed := issue("spiffe://omnimesh.local/ns/prod/sa/orders")
	open(renewed)
	if got := ln.accepted.Load(); got != 2 {
		t.Errorf("after the certificate was renewed there were %d connections, want 2", got)
	}
}

func TestClient_ParallelIdentitiesNeverMix(t *testing.T) {
	issue, serverSVID, bundle := testSVID(t, testServerID)
	port := startBackend(t, echo)

	names := []string{"orders", "billing"}
	svids := map[string]*x509svid.SVID{}
	authorizer := &identityAuthorizer{want: map[string]string{}}
	var services []model.NodeServiceInfo
	for _, name := range names {
		svids[name] = issue("spiffe://omnimesh.local/ns/prod/sa/" + name)
		authorizer.want[name] = svids[name].ID.String()
		services = append(services, model.NodeServiceInfo{Namespace: "prod", Name: name, ID: name + "-1", Host: "127.0.0.1", Port: port})
	}
	ln := startTLSServer(t, serverSVID, bundle, services, authorizer)
	host := ln.Addr().String()
	client := hbone.NewClient()

	var wg sync.WaitGroup
	for _, name := range names {
		for range 4 {
			wg.Go(func() {
				for i := range 40 {
					conn, err := openTunnel(context.Background(), client, host, name+"-1", svids[name], bundle)
					if err != nil {
						t.Errorf("%s: open tunnel: %v", name, err)
						return
					}
					if err := checkEcho(conn, name); err != nil {
						t.Errorf("%s: echo: %v", name, err)
					}
					_ = conn.Close()
					if i%10 == 0 {
						runtime.GC() // lets the runtime reuse the addresses of old configurations
					}
				}
			})
		}
	}
	wg.Wait()
	if got := authorizer.mismatches.Load(); got != 0 {
		t.Errorf("%d tunnels reached the server with another identity", got)
	}
}

// A service that stops reading must only block its own tunnel, although the tunnels
// share one connection.
func TestClient_StalledTunnelDoesNotBlockOthers(t *testing.T) {
	issue, serverSVID, bundle := testSVID(t, testServerID)
	release := make(chan struct{})
	stalledPort := startBackend(t, func(conn net.Conn) { defer conn.Close(); <-release })
	echoPort := startBackend(t, echo)
	ln := startTLSServer(t, serverSVID, bundle, []model.NodeServiceInfo{
		{Namespace: "prod", Name: "stalled", ID: "stalled-1", Host: "127.0.0.1", Port: stalledPort},
		{Namespace: "prod", Name: "echo", ID: "echo-1", Host: "127.0.0.1", Port: echoPort},
	}, nil)
	host := ln.Addr().String()
	client := hbone.NewClient()
	svid := issue("spiffe://omnimesh.local/ns/prod/sa/orders")

	for range 3 {
		stalled, err := openTunnel(context.Background(), client, host, "stalled-1", svid, bundle)
		if err != nil {
			t.Fatalf("open stalled tunnel: %v", err)
		}
		defer stalled.Close()

		var written atomic.Int64
		go func() {
			block := make([]byte, 64<<10)
			for {
				n, err := stalled.Write(block)
				written.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
		// Wait until no more data fits.
		for last := int64(-1); written.Load() != last || last == 0; {
			last = written.Load()
			time.Sleep(200 * time.Millisecond)
		}
	}
	defer close(release)

	done := make(chan error, 1)
	go func() {
		conn, err := openTunnel(context.Background(), client, host, "echo-1", svid, bundle)
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		done <- checkEcho(conn, "hello")
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("tunnel beside stalled ones: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("a stalled tunnel blocked another one")
	}
	if got := ln.accepted.Load(); got != 1 {
		t.Errorf("the tunnels used %d connections, want 1: the test must share one", got)
	}
}

// More tunnels than one connection allows must open another connection, not wait.
func TestClient_ManyParallelTunnels(t *testing.T) {
	issue, serverSVID, bundle := testSVID(t, testServerID)
	port := startBackend(t, echo)
	ln := startTLSServer(t, serverSVID, bundle, []model.NodeServiceInfo{
		{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: port},
	}, nil)
	client := hbone.NewClient()
	svid := issue("spiffe://omnimesh.local/ns/prod/sa/orders")

	for i := range 250 {
		conn, err := openTunnel(context.Background(), client, ln.Addr().String(), "payments-1", svid, bundle)
		if err != nil {
			t.Fatalf("tunnel %d: %v", i, err)
		}
		defer conn.Close()
		if err := checkEcho(conn, "hello"); err != nil {
			t.Fatalf("tunnel %d: %v", i, err)
		}
	}
	if got := ln.accepted.Load(); got < 2 || got > 5 {
		t.Errorf("250 open tunnels used %d connections, want a few", got)
	}
}
