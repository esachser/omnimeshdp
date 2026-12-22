// SPDX-License-Identifier: GPL-3.0-or-later

package proxy_test

import (
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/application/nodegate"
	"github.com/esachser/omnimeshdp/internal/application/proxy"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

func blockUpdate(kind omnimeshv1.ScopeUpdateType, nodes ...string) *omnimeshv1.ScopeUpdate {
	return &omnimeshv1.ScopeUpdate{Type: kind, BlockedNodes: nodes}
}

func TestRouter_SkipsBlockedNodes(t *testing.T) {
	const add, remove = omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD, omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_REMOVE
	snapshot := func(blocked ...string) *omnimeshv1.ScopeSnapshot {
		return &omnimeshv1.ScopeSnapshot{
			Services: []*omnimeshv1.ServiceInfo{{Namespace: "prod", Name: "api", MeshAddr: "10.0.0.5", Port: 80}},
			Routes: []*omnimeshv1.RouteInfo{{Namespace: "prod", ServiceName: "api", TargetNodes: []*omnimeshv1.NodeEndpointInfo{
				{NodeId: "node-b", RouteName: "b", Addr: "192.0.2.1:15008"}, {NodeId: "node-c", RouteName: "c", Addr: "192.0.2.2:15008"},
			}}},
			BlockedNodes: blocked,
		}
	}
	router := proxy.NewRouterWithNode("node-a", "default")
	steps := []struct {
		name    string
		change  func()
		want    []string // nodes that are used
		blocked []string // in the configuration to be saved
	}{
		{"none", func() { router.ApplySnapshot(snapshot()) }, []string{"node-b", "node-c"}, nil},
		{"by an update", func() { router.ApplyUpdate(blockUpdate(add, "node-b")) }, []string{"node-c"}, []string{"node-b"}},
		{"all", func() { router.ApplyUpdate(blockUpdate(add, "node-c")) }, nil, []string{"node-b", "node-c"}},
		{"unblocked", func() { router.ApplyUpdate(blockUpdate(remove, "node-b")) }, []string{"node-b"}, []string{"node-c"}},
		{"by a snapshot", func() { router.ApplySnapshot(snapshot("node-b")) }, []string{"node-c"}, []string{"node-b"}},
	}
	for _, step := range steps {
		step.change()
		var used []string
		for range 100 {
			route, _, err := router.ResolveRouteWithExclusions("10.0.0.5", 80, "192.0.2.9:15008", nil)
			if err != nil {
				if !errors.Is(err, domain.ErrNoHealthyEndpoints) {
					t.Fatalf("%s: error = %v", step.name, err)
				}
				break
			}
			if !slices.Contains(used, route.NodeID) {
				used = append(used, route.NodeID)
			}
		}
		slices.Sort(used)
		if !slices.Equal(used, step.want) {
			t.Errorf("%s: used nodes = %v, want %v", step.name, used, step.want)
		}
		if got := router.Config().BlockedNodes; !slices.Equal(got, step.blocked) {
			t.Errorf("%s: blocked nodes in Config() = %v, want %v", step.name, got, step.blocked)
		}
	}
}

// The calling agent cuts its own tunnels to a blocked node, and uses another node for new
// connections, also when the router still chooses the blocked one.
func TestClientSideService_ClosesTunnelsToBlockedNode(t *testing.T) {
	startNamed := func(name string) int {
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
				go func() {
					defer conn.Close()
					if _, err := io.ReadFull(conn, make([]byte, 4)); err == nil {
						_, _ = conn.Write([]byte(name))
						_, _ = io.Copy(io.Discard, conn)
					}
				}()
			}
		}()
		return ln.Addr().(*net.TCPAddr).Port
	}
	h := startAuthzMTLSHarness(t, model.DefaultAuthorizationConfig(), "spiffe://omnimesh.local/ns/prod/sa/worker", "tcp", startNamed("node-b"), startNamed("node-c"))
	h.authzEngine.ApplyUpdate(&omnimeshv1.ScopeUpdate{AuthzPolicies: []*omnimeshv1.AuthzPolicyInfo{{
		Name: "allow-worker", Namespace: "prod", Action: "ALLOW",
		Source: &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "worker"}, Destination: &omnimeshv1.SelectorInfo{Namespace: "prod", Name: "api"},
	}}})
	gate := nodegate.New()
	h.clientService.SetNodeGate(gate)

	// connect opens a connection and says which node answers.
	connect := func() (net.Conn, string) {
		conn, err := net.Dial("tcp", h.clientAddr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		node := make([]byte, 6)
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, node); err != nil {
			t.Fatalf("no node answered: %v", err)
		}
		return conn, string(node)
	}
	open := make(map[string]net.Conn)
	for range 100 {
		if conn, node := connect(); open[node] == nil {
			open[node] = conn
		}
		if len(open) == 2 {
			break
		}
	}
	if len(open) != 2 {
		t.Fatalf("connections with %d nodes, want both", len(open))
	}

	gate.ApplyUpdate(blockUpdate(omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD, "node-b"))
	_ = open["node-b"].SetReadDeadline(time.Now().Add(2 * time.Second))
	var timeout net.Error
	if _, err := open["node-b"].Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) || errors.As(err, &timeout) && timeout.Timeout() {
		t.Errorf("connection with the blocked node: error = %v, want a reset", err)
	}
	_ = open["node-c"].SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := open["node-c"].Read(make([]byte, 1)); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Errorf("connection with the other node: error = %v, want it to stay", err)
	}
	onlyOther := func() {
		t.Helper()
		for range 20 {
			if _, node := connect(); node != "node-c" {
				t.Fatalf("%s answered a new connection, want node-c", node)
			}
		}
	}
	onlyOther()
	h.clientService.SetNodeGate(blocksWhileOpening("node-b"))
	onlyOther()
}

// blocksWhileOpening is a gate that blocks the node just after a connection was let in.
type blocksWhileOpening string

func (b blocksWhileOpening) Enter(nodeID string, closeConn func()) (leave func(), err error) {
	if nodeID == string(b) {
		closeConn()
	}
	return func() {}, nil
}
