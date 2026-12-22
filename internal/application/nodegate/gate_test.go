// SPDX-License-Identifier: GPL-3.0-or-later

package nodegate_test

import (
	"errors"
	"testing"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/application/nodegate"
	"github.com/esachser/omnimeshdp/internal/domain"
)

const (
	add    = omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_ADD
	remove = omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_REMOVE
)

func update(kind omnimeshv1.ScopeUpdateType, nodes ...string) func(*nodegate.Gate) {
	return func(g *nodegate.Gate) {
		g.ApplyUpdate(&omnimeshv1.ScopeUpdate{Type: kind, BlockedNodes: nodes})
	}
}

func snapshot(nodes ...string) func(*nodegate.Gate) {
	return func(g *nodegate.Gate) { g.ApplySnapshot(&omnimeshv1.ScopeSnapshot{BlockedNodes: nodes}) }
}

func TestGate_NewConnections(t *testing.T) {
	tests := []struct {
		name    string
		changes []func(*nodegate.Gate)
		node    string
		blocked bool
	}{
		{"nothing received", nil, "node-a", false},
		{"blocked by a snapshot", []func(*nodegate.Gate){snapshot("node-a")}, "node-a", true},
		{"blocked by an update", []func(*nodegate.Gate){snapshot(), update(add, "node-a")}, "node-a", true},
		{"another node is blocked", []func(*nodegate.Gate){snapshot("node-b")}, "node-a", false},
		{"stays blocked after another update", []func(*nodegate.Gate){snapshot("node-a"), update(add, "node-b"), update(remove)}, "node-a", true},
		{"unblocked by an update", []func(*nodegate.Gate){snapshot("node-a"), update(remove, "node-a")}, "node-a", false},
		{"unblocked while disconnected", []func(*nodegate.Gate){snapshot("node-a"), snapshot()}, "node-a", false},
		{"unknown node", []func(*nodegate.Gate){snapshot("")}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := nodegate.New()
			for _, change := range tt.changes {
				change(g)
			}
			leave, err := g.Enter(tt.node, func() { t.Error("a connection was closed") })
			if got := errors.Is(err, domain.ErrNodeBlocked); got != tt.blocked {
				t.Fatalf("Enter() error = %v, want blocked %v", err, tt.blocked)
			}
			if err == nil {
				leave()
			}
		})
	}
}

func TestGate_ClosesOpenConnections(t *testing.T) {
	for name, block := range map[string]func(*nodegate.Gate){"update": update(add, "node-a"), "snapshot": snapshot("node-a")} {
		t.Run(name, func(t *testing.T) {
			g := nodegate.New()
			closed := make(map[string]int)
			enter := func(connection, node string) func() {
				var leave func()
				leave, err := g.Enter(node, func() {
					closed[connection]++
					leave() // as a handler does that ends at once
				})
				if err != nil {
					t.Fatal(err)
				}
				return leave
			}
			enter("first", "node-a")
			enter("second", "node-a")
			enter("other node", "node-b")
			enter("ended", "node-a")()

			block(g)
			block(g)
			if len(closed) != 2 || closed["first"] != 1 || closed["second"] != 1 {
				t.Errorf("closed = %v, want first and second once each", closed)
			}
		})
	}
}
