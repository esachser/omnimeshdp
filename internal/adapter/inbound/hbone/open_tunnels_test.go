// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/application/authz"
	"github.com/esachser/omnimeshdp/internal/application/httpproxy"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// recheckedBy is when a change of the policies has certainly had its effect.
const recheckedBy = 1500 * time.Millisecond

// policyServer is a receiving agent that enforces policies from the control plane. The
// service payments-1 behind it is backend.
type policyServer struct {
	addr   string
	engine *authz.Engine
	server *hbone.Server
}

func startPolicyServer(t *testing.T, backend net.Listener, withBridge bool, policies ...*omnimeshv1.AuthzPolicyInfo) *policyServer {
	t.Helper()
	config := model.DefaultAuthorizationConfig()
	config.EnforceL7 = withBridge
	unverified := true // the test uses no TLS
	config.AllowUnverifiedIdentity = &unverified
	engine, err := authz.NewEngine(config, authz.WithTrustDomain("omnimesh.local"))
	if err != nil {
		t.Fatal(err)
	}
	engine.ApplySnapshot(&omnimeshv1.ScopeSnapshot{
		AuthzPolicies: policies,
		Routes:        []*omnimeshv1.RouteInfo{ordersRoute()},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := hbone.NewServer(ln.Addr().String())
	server.SetServices([]model.NodeServiceInfo{{Namespace: "prod", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: backend.Addr().(*net.TCPAddr).Port}})
	server.SetAuthorizer(engine)
	if withBridge {
		httpConfig := model.DefaultHTTPConfig()
		httpConfig.SniffTimeout = "50ms"
		bridge, err := httpproxy.NewBridge(httpConfig, true)
		if err != nil {
			t.Fatal(err)
		}
		bridge.SetAuthorizer(engine)
		server.SetHTTPBridge(bridge)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = server.Serve(ctx, ln) }()
	return &policyServer{addr: ln.Addr().String(), engine: engine, server: server}
}

func (s *policyServer) update(kind omnimeshv1.ScopeUpdateType, update *omnimeshv1.ScopeUpdate) {
	update.Type = kind
	s.engine.ApplyUpdate(update)
	s.server.PoliciesChanged()
}

func (s *policyServer) open(t *testing.T, caller string) net.Conn {
	t.Helper()
	tunnel, err := hbone.NewClient().OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
		ConnectTimeout: 2 * time.Second, TargetHost: s.addr, RealDest: "10.0.0.5:8080", NodeServiceID: "payments-1", Identity: caller, SourceNodeID: "node-a",
	})
	if err != nil {
		t.Fatalf("open tunnel: %v", err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	return tunnel.Conn()
}

// ordersRoute says that an instance of orders with the label tier=web runs on node-a.
func ordersRoute() *omnimeshv1.RouteInfo {
	return &omnimeshv1.RouteInfo{Namespace: "prod", ServiceName: "orders", TargetNodes: []*omnimeshv1.NodeEndpointInfo{{NodeId: "node-a", Labels: map[string]string{"tier": "web"}}}}
}

func policy(name, action, caller string) *omnimeshv1.AuthzPolicyInfo {
	return &omnimeshv1.AuthzPolicyInfo{
		Name: name, Namespace: "prod", Action: action,
		Source:      &omnimeshv1.SelectorInfo{Namespace: "prod", Name: caller},
		Destination: &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "payments"},
	}
}

func onlyGet(p *omnimeshv1.AuthzPolicyInfo) *omnimeshv1.AuthzPolicyInfo {
	p.Rules = []*omnimeshv1.AuthzRuleInfo{{Http: &omnimeshv1.HttpAuthzRuleInfo{Methods: []string{"GET"}}}}
	return p
}

func listenLocal(t *testing.T, serve func(net.Conn)) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return ln
}

func echoBack(conn net.Conn) {
	defer conn.Close()
	_, _ = io.Copy(conn, conn)
}

const (
	modify = omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_MODIFY
	remove = omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_REMOVE
)

// A change of the policies closes the open TCP connections that are no longer allowed, and
// no others.
func TestHBONEServer_ClosesTunnelsNoLongerAllowed(t *testing.T) {
	labelled := policy("allow-orders", "ALLOW", "orders")
	labelled.Source.Labels = map[string]string{"tier": "web"}
	dryRun := policy("deny-orders", "DENY", "orders")
	dryRun.DryRun = true
	policies := func(p ...*omnimeshv1.AuthzPolicyInfo) *omnimeshv1.ScopeUpdate {
		return &omnimeshv1.ScopeUpdate{AuthzPolicies: p}
	}
	tests := []struct {
		name       string
		allow      *omnimeshv1.AuthzPolicyInfo // default: orders may call payments
		kind       omnimeshv1.ScopeUpdateType
		update     *omnimeshv1.ScopeUpdate
		bridgeOnly bool
		wantClosed bool
	}{
		{name: "DENY added", kind: modify, update: policies(policy("deny-orders", "DENY", "orders")), wantClosed: true},
		{name: "ALLOW removed", kind: remove, update: policies(policy("allow-orders", "ALLOW", "orders")), wantClosed: true},
		{name: "ALLOW needs HTTP now", kind: modify, update: policies(onlyGet(policy("allow-orders", "ALLOW", "orders"))), wantClosed: true},
		{name: "DENY in dry run", kind: modify, update: policies(dryRun)},
		{name: "DENY for another service", kind: modify, update: policies(policy("deny-x", "DENY", "x"))},
		{name: "calling node shuts down", allow: labelled, kind: remove, update: &omnimeshv1.ScopeUpdate{Routes: []*omnimeshv1.RouteInfo{ordersRoute()}}},
	}
	for _, withBridge := range []bool{false, true} {
		for _, tt := range tests {
			name := tt.name + "/raw"
			if withBridge {
				name = tt.name + "/bridge"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				allow := tt.allow
				if allow == nil {
					allow = policy("allow-orders", "ALLOW", "orders")
				}
				s := startPolicyServer(t, listenLocal(t, echoBack), withBridge, allow, policy("allow-billing", "ALLOW", "billing"))
				orders, billing := s.open(t, ordersID), s.open(t, billingID)
				for _, conn := range []net.Conn{orders, billing} {
					if err := sendAndReceive(conn, "before"); err != nil {
						t.Fatalf("echo before the change: %v", err)
					}
				}
				s.update(tt.kind, tt.update)
				time.Sleep(recheckedBy)
				err := sendAndReceive(orders, "after")
				if (err != nil) != tt.wantClosed {
					t.Errorf("echo after the change: error = %v, want closed = %v", err, tt.wantClosed)
				}
				if errors.Is(err, io.EOF) {
					t.Error("the tunnel ended like a complete transfer, want an error")
				}
				if err := sendAndReceive(billing, "after"); err != nil {
					t.Errorf("the tunnel of another caller ended: %v", err)
				}
			})
		}
	}
}

// Requests on an open HTTP connection are checked one by one, so a new rule for requests
// does not close it. A policy that denies the caller does.
func TestHBONEServer_HTTPConnectionsStayForRequestRules(t *testing.T) {
	t.Parallel()
	backend := listenLocal(t, func(conn net.Conn) {
		defer conn.Close()
		in := bufio.NewReader(conn)
		for {
			if _, err := http.ReadRequest(in); err != nil {
				return
			}
			if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
				return
			}
		}
	})
	s := startPolicyServer(t, backend, true, policy("allow-orders", "ALLOW", "orders"))
	conn := s.open(t, ordersID)
	in := bufio.NewReader(conn)
	get := func() (int, error) {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: payments\r\n\r\n"); err != nil {
			return 0, err
		}
		resp, err := http.ReadResponse(in, nil)
		if err != nil {
			return 0, err
		}
		_, err = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, err
	}
	if code, err := get(); err != nil || code != http.StatusOK {
		t.Fatalf("GET before the change = %d, %v", code, err)
	}
	s.update(modify, &omnimeshv1.ScopeUpdate{AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{onlyGet(policy("allow-orders", "ALLOW", "orders"))}})
	time.Sleep(recheckedBy)
	if code, err := get(); err != nil || code != http.StatusOK {
		t.Errorf("GET on the open connection after a rule for GET = %d, %v, want 200", code, err)
	}
	s.update(modify, &omnimeshv1.ScopeUpdate{AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{policy("deny-orders", "DENY", "orders")}})
	time.Sleep(recheckedBy)
	if code, err := get(); err == nil {
		t.Errorf("GET on the open connection after a DENY = %d, want it closed", code)
	}
}

// A caller that does not read cannot keep its tunnel, or the connection to the service.
func TestHBONEServer_ClosesTunnelOfCallerThatDoesNotRead(t *testing.T) {
	for name, withBridge := range map[string]bool{"raw": false, "bridge": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ended := make(chan struct{})
			backend := listenLocal(t, func(conn net.Conn) {
				defer close(ended)
				defer conn.Close()
				data := []byte(strings.Repeat("x", 64<<10))
				for {
					if _, err := conn.Write(data); err != nil {
						return
					}
				}
			})
			s := startPolicyServer(t, backend, withBridge, policy("allow-orders", "ALLOW", "orders"))
			s.open(t, ordersID)
			time.Sleep(300 * time.Millisecond) // until all buffers are full
			s.update(remove, &omnimeshv1.ScopeUpdate{AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{policy("allow-orders", "ALLOW", "orders")}})
			select {
			case <-ended:
			case <-time.After(recheckedBy + 2*time.Second):
				t.Error("the connection to the service is still open")
			}
		})
	}
}
