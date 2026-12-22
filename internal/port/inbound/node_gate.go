// SPDX-License-Identifier: GPL-3.0-or-later

package inbound

// NodeGate knows which nodes an operator has blocked (E04-12). Every connection with
// another node passes it, in both directions.
type NodeGate interface {
	// Enter registers a connection with the node. Its error is domain.ErrNodeBlocked if
	// the node is blocked. When the node is blocked later, closeConn is called, at most
	// once and possibly before Enter returns. The caller must call leave when the
	// connection has ended.
	Enter(nodeID string, closeConn func()) (leave func(), err error)
}
