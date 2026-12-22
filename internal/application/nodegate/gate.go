// SPDX-License-Identifier: GPL-3.0-or-later

// Package nodegate refuses connections with blocked nodes and closes the open ones
// (spec/authorization.md). It is separate from the authorization policies, so that no
// policy and no dry run can allow a blocked node.
package nodegate

import (
	"log"
	"sync"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
)

// Gate implements inbound.NodeGate with the blocked nodes that the control plane sends.
type Gate struct {
	mu      sync.Mutex
	blocked map[string]struct{}
	open    map[string]map[*connection]struct{} // by node id
}

type connection struct{ close func() }

// New returns a Gate that blocks no node.
func New() *Gate {
	return &Gate{blocked: make(map[string]struct{}), open: make(map[string]map[*connection]struct{})}
}

// Enter registers a connection with the node, see inbound.NodeGate. A connection whose
// node is not known, with an empty id, is always let in.
func (g *Gate) Enter(nodeID string, closeConn func()) (leave func(), err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, blocked := g.blocked[nodeID]; blocked {
		return nil, domain.ErrNodeBlocked
	}
	c := &connection{close: closeConn}
	if g.open[nodeID] == nil {
		g.open[nodeID] = make(map[*connection]struct{})
	}
	g.open[nodeID][c] = struct{}{}
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.open[nodeID], c)
		if len(g.open[nodeID]) == 0 {
			delete(g.open, nodeID)
		}
	}, nil
}

// ApplySnapshot replaces the blocked nodes with those of a full configuration.
func (g *Gate) ApplySnapshot(snapshot *omnimeshv1.ScopeSnapshot) {
	g.change(func() {
		clear(g.blocked)
		for _, id := range snapshot.GetBlockedNodes() {
			g.blocked[id] = struct{}{}
		}
	})
}

// ApplyUpdate blocks or unblocks the nodes of an update.
func (g *Gate) ApplyUpdate(update *omnimeshv1.ScopeUpdate) {
	g.change(func() {
		for _, id := range update.GetBlockedNodes() {
			if update.GetType() == omnimeshv1.ScopeUpdateType_SCOPE_UPDATE_TYPE_REMOVE {
				delete(g.blocked, id)
			} else {
				g.blocked[id] = struct{}{}
			}
		}
	})
}

// change calls apply and closes the open connections with nodes that are blocked then.
func (g *Gate) change(apply func()) {
	g.mu.Lock()
	apply()
	var closing []*connection
	for id := range g.blocked {
		if id == "" {
			delete(g.blocked, id) // would match connections whose node is not known
			continue
		}
		if n := len(g.open[id]); n > 0 {
			log.Printf("Node %q is blocked: closing %d open connections with it\n", id, n)
		}
		for c := range g.open[id] {
			closing = append(closing, c)
		}
		delete(g.open, id)
	}
	g.mu.Unlock()
	// Without the lock, because closing a connection can make its handler call leave.
	for _, c := range closing {
		c.close()
	}
}

var _ inbound.NodeGate = (*Gate)(nil)
