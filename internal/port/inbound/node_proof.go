// SPDX-License-Identifier: GPL-3.0-or-later

package inbound

// NodeProver proves to another agent on which node this agent runs.
type NodeProver interface {
	// ProveNode returns a token that only the agent of destNodeID accepts.
	ProveNode(destNodeID string) (string, error)
}

// NodeVerifier checks which node calls.
type NodeVerifier interface {
	// VerifyNode returns the node that made proof for this node.
	VerifyNode(proof string) (nodeID string, err error)
}
