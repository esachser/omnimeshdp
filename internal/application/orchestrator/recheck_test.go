// SPDX-License-Identifier: GPL-3.0-or-later

package orchestrator_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/application/orchestrator"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// A policy from the control plane closes an open connection that it no longer allows, and
// so does the block of the calling node, whether it comes as an update or with the snapshot
// of a new stream.
func TestOrchestrator_ChangeClosesOpenConnections(t *testing.T) {
	policy := func(action string) []*omnimeshv1.AuthzPolicyInfo {
		return []*omnimeshv1.AuthzPolicyInfo{{Name: "orders", Namespace: "default", Action: action,
			Source:      &omnimeshv1.SelectorInfo{Namespace: "default", Name: "orders"},
			Destination: &omnimeshv1.SelectorInfo{Namespace: "default", Name: "payments"}}}
	}
	tests := []struct {
		name        string
		viaSnapshot bool
		policies    []*omnimeshv1.AuthzPolicyInfo
		blocked     []string
	}{
		{"policy in an update", false, policy("DENY"), nil},
		{"policy in a snapshot", true, policy("DENY"), nil},
		{"block in an update", false, nil, []string{"node-a"}},
		{"block in a snapshot", true, policy("ALLOW"), []string{"node-a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			backend, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			go func() {
				if conn, err := backend.Accept(); err == nil {
					_, _ = io.Copy(conn, conn)
					_ = conn.Close()
				}
			}()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			cfg := validTestConfig()
			cfg.Spire.Disabled = true
			cfg.Listeners.ExternalAddr = "external"
			cfg.Services = []model.NodeServiceInfo{{Namespace: "default", Name: "payments", ID: "payments-1", Host: "127.0.0.1", Port: backend.Addr().(*net.TCPAddr).Port}}
			unverified := true
			cfg.Authorization.AllowUnverifiedIdentity = &unverified
			cp := &mockControlPlaneClient{
				snapshotToReturn: &omnimeshv1.ScopeSnapshot{AuthzPolicies: policy("ALLOW"), Namespaces: []*omnimeshv1.NamespaceInfo{{Name: "default", Subnets: []string{"10.10.10.0/24"}}}},
				updatesCh:        make(chan *omnimeshv1.ScopeUpdate),
			}
			lost := &reconnectingControlPlane{mockControlPlaneClient: cp, lose: make(chan struct{})}
			orch := orchestrator.NewOrchestrator(
				orchestrator.WithConfig(cfg),
				orchestrator.WithRetryInterval(10*time.Millisecond),
				orchestrator.WithProcessorFactory(func(string, []string, uint16) (outbound.PacketProcessor, error) {
					return &mockUpdatableProcessor{}, nil
				}),
				orchestrator.WithControlPlaneClientFactory(func(string, outbound.TLSConfigProvider) outbound.ControlPlaneClient { return lost }),
				orchestrator.WithListenerOpener(func(_, address string) (net.Listener, error) {
					if address == "external" {
						return listener, nil
					}
					return newMockListener(address), nil
				}),
			)
			stop := start(orch)
			defer func() { _ = stop() }()

			var tunnel *hbone.Tunnel
			waitFor(t, "a tunnel is open", func() bool {
				tunnel, err = hbone.NewClient().OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
					ConnectTimeout: time.Second, TargetHost: listener.Addr().String(), RealDest: "10.10.10.1:80", NodeServiceID: "payments-1",
					Identity: "spiffe://omnimesh.local/ns/default/sa/orders", SourceNodeID: "node-a",
				})
				return err == nil
			})
			defer tunnel.Close()
			conn, buf := tunnel.Conn(), make([]byte, 4)
			ping := func() error {
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := conn.Write([]byte("ping")); err != nil {
					return err
				}
				_, err := io.ReadFull(conn, buf)
				return err
			}
			if err := ping(); err != nil {
				t.Fatalf("before the change: %v", err)
			}
			if tt.viaSnapshot {
				cp.mu.Lock()
				cp.reconnectSnapshot = &omnimeshv1.ScopeSnapshot{AuthzPolicies: tt.policies, BlockedNodes: tt.blocked, Namespaces: cp.snapshotToReturn.Namespaces}
				cp.mu.Unlock()
				close(lost.lose)
			} else {
				cp.updatesCh <- &omnimeshv1.ScopeUpdate{Type: omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_MODIFY, AuthzPolicies: tt.policies, BlockedNodes: tt.blocked}
			}
			waitFor(t, "the tunnel ends", func() bool { return ping() != nil })
		})
	}
}

// reconnectingControlPlane loses its first stream when lose is closed.
type reconnectingControlPlane struct {
	*mockControlPlaneClient
	lose chan struct{}
	lost bool // only the goroutine that receives updates uses it
}

func (c *reconnectingControlPlane) StreamUpdates(ctx context.Context, onUpdate func(*omnimeshv1.ScopeUpdate)) error {
	if c.lost {
		return c.mockControlPlaneClient.StreamUpdates(ctx, onUpdate)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-c.lose:
			cancel()
		case <-ctx.Done():
		}
	}()
	_ = c.mockControlPlaneClient.StreamUpdates(ctx, onUpdate)
	c.lost = true
	return io.ErrUnexpectedEOF
}
