// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// allowAllAuthorizer allows every request, like a permissive policy, and records them.
type allowAllAuthorizer struct {
	mu       sync.Mutex
	requests []model.AuthzRequest
}

func (a *allowAllAuthorizer) RecheckConnection(ctx context.Context, req model.AuthzRequest, _ model.AuthzDecision) model.AuthzDecision {
	return a.AuthorizeConnection(ctx, req)
}

func (a *allowAllAuthorizer) AuthorizeConnection(_ context.Context, req model.AuthzRequest) model.AuthzDecision {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests = append(a.requests, req)
	return model.AuthzDecision{Allowed: true, Reason: model.AuthzReasonExplicitAllow}
}

func (a *allowAllAuthorizer) AuthorizeHTTP(context.Context, model.AuthzRequest) model.AuthzDecision {
	return model.AuthzDecision{Allowed: true, Reason: model.AuthzReasonExplicitAllow}
}

// countedBackend counts the connections it accepts.
func countedBackend(t *testing.T) (net.Listener, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	return ln, &accepted
}

func startServer(t *testing.T, services []model.NodeServiceInfo, authorizer *allowAllAuthorizer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := hbone.NewServer(ln.Addr().String())
	srv.SetServices(services)
	srv.SetAuthorizer(authorizer)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String()
}

// The receiving agent must only connect to services registered on it, never to an
// address that the caller names, even when policies allow everything.
func TestHBONEServer_DialsOnlyRegisteredServices(t *testing.T) {
	service, _ := countedBackend(t)
	other, otherAccepted := countedBackend(t)
	port := service.Addr().(*net.TCPAddr).Port
	addr := startServer(t, []model.NodeServiceInfo{
		{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: port},
	}, &allowAllAuthorizer{})

	tests := []struct {
		name      string
		serviceID string
	}{
		{"no service id", ""},
		{"unknown service id", "admin-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tunnel, err := hbone.NewClient().OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
				ConnectTimeout: 2 * time.Second,
				TargetHost:     addr,
				RealDest:       other.Addr().String(),
				NodeServiceID:  tt.serviceID,
			})
			if err == nil {
				_ = tunnel.Close()
				t.Errorf("OpenTunnelWithOptions() succeeded, want an error")
			}
		})
	}
	time.Sleep(100 * time.Millisecond) // give a wrong dial time to be counted
	if got := otherAccepted.Load(); got != 0 {
		t.Errorf("the agent connected %d times to an address named by the caller, want 0", got)
	}
}

// Port rules must see the port that is really dialed, not the one the caller claims.
func TestHBONEServer_AuthorizesDialedPort(t *testing.T) {
	service, accepted := countedBackend(t)
	port := service.Addr().(*net.TCPAddr).Port
	authorizer := &allowAllAuthorizer{}
	addr := startServer(t, []model.NodeServiceInfo{
		{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: port},
	}, authorizer)

	tunnel, err := hbone.NewClient().OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
		ConnectTimeout: 2 * time.Second,
		TargetHost:     addr,
		RealDest:       "10.0.0.5:443", // a port that a policy allows
		NodeServiceID:  "payments-1",
	})
	if err != nil {
		t.Fatalf("OpenTunnelWithOptions() error = %v", err)
	}
	_ = tunnel.Close()
	for deadline := time.Now().Add(5 * time.Second); accepted.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}

	authorizer.mu.Lock()
	defer authorizer.mu.Unlock()
	if len(authorizer.requests) != 1 {
		t.Fatalf("got %d authorization requests, want 1", len(authorizer.requests))
	}
	if got := authorizer.requests[0].DestPort; got != port {
		t.Errorf("authorized port = %d, want the dialed port %d", got, port)
	}
}

// serviceAt returns a registered service that listens on addr.
func serviceAt(t *testing.T, id, addr string) model.NodeServiceInfo {
	t.Helper()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port of %q: %v", addr, err)
	}
	return model.NodeServiceInfo{Namespace: "test", Name: id, ID: id, Host: host, Port: port}
}
