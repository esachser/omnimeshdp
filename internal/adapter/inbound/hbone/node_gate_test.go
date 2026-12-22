// SPDX-License-Identifier: GPL-3.0-or-later

package hbone_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/adapter/inbound/hbone"
	"github.com/esachser/omnimeshdp/internal/application/nodegate"
	"github.com/esachser/omnimeshdp/internal/domain"
)

// A blocked node loses its tunnels and gets no new ones, whatever the policies say.
func TestHBONEServer_RefusesBlockedNode(t *testing.T) {
	for name, withPolicies := range map[string]bool{"allowed by a policy": true, "without authorization": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backendEnded := make(chan struct{}, 2)
			backend := listenLocal(t, func(conn net.Conn) {
				echoBack(conn)
				backendEnded <- struct{}{}
			})
			s := startPolicyServer(t, backend, false, policy("allow-orders", "ALLOW", "orders"))
			if !withPolicies {
				s.server.SetAuthorizer(nil)
			}
			gate := nodegate.New()
			s.server.SetNodeGate(gate)
			open := func(node string) (net.Conn, error) {
				tunnel, err := hbone.NewClient().OpenTunnelWithOptions(context.Background(), hbone.TunnelOptions{
					ConnectTimeout: 2 * time.Second, TargetHost: s.addr, RealDest: "10.0.0.5:8080", NodeServiceID: "payments-1", Identity: ordersID, SourceNodeID: node,
				})
				if err != nil {
					return nil, err
				}
				t.Cleanup(func() { _ = tunnel.Close() })
				return tunnel.Conn(), nil
			}
			ping := func(conn net.Conn) error {
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := conn.Write([]byte("ping")); err != nil {
					return err
				}
				_, err := io.ReadFull(conn, make([]byte, 4))
				return err
			}
			blocked, err := open("node-a")
			if err != nil {
				t.Fatal(err)
			}
			other, err := open("node-b")
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(ping(blocked), ping(other)); err != nil {
				t.Fatalf("before the block: %v", err)
			}

			start := time.Now()
			gate.ApplyUpdate(&omnimeshv1.ScopeUpdate{Type: omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD, BlockedNodes: []string{"node-a"}})
			_ = blocked.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := blocked.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
				t.Errorf("read in the tunnel of the blocked node: error = %v, want a reset", err)
			}
			// Well before a check of the policies, which is a second later.
			if took := time.Since(start); took > 500*time.Millisecond {
				t.Errorf("the tunnel was closed after %v, want at once", took)
			}
			select {
			case <-backendEnded:
			case <-time.After(2 * time.Second):
				t.Error("the connection to the service stays open")
			}
			var status *domain.TunnelStatusError
			if _, err := open("node-a"); !errors.As(err, &status) || status.StatusCode != http.StatusForbidden {
				t.Errorf("new tunnel of the blocked node: error = %v, want status 403", err)
			}
			if err := ping(other); err != nil {
				t.Errorf("tunnel of the other node: %v", err)
			}

			gate.ApplyUpdate(&omnimeshv1.ScopeUpdate{Type: remove, BlockedNodes: []string{"node-a"}})
			conn, err := open("node-a")
			if err != nil {
				t.Fatalf("after unblocking: %v", err)
			}
			if err := ping(conn); err != nil {
				t.Errorf("after unblocking: %v", err)
			}
		})
	}
}
