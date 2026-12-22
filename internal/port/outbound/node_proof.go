// SPDX-License-Identifier: GPL-3.0-or-later

package outbound

// NodeProofProvider signs and checks the tokens with which an agent proves on which node
// it runs. An agent signs them with the key of its own SVID, so SPIRE is not asked.
type NodeProofProvider interface {
	// SignNodeProof returns a token that names nodeID and is only for audience.
	SignNodeProof(nodeID, audience string) (string, error)
	// VerifyNodeProof returns the node that token names and the SPIFFE ID that signed it.
	// The caller must check that they belong together.
	VerifyNodeProof(token, audience string) (nodeID, spiffeID string, err error)
}
