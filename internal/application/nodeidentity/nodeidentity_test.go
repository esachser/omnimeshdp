// SPDX-License-Identifier: GPL-3.0-or-later

package nodeidentity

import (
	"errors"
	"strings"
	"testing"

	"github.com/esachser/omnimeshdp/internal/domain"
)

// fakeProofs signs as spiffeID. Its tokens are "node|audience|SPIFFE ID".
type fakeProofs struct{ spiffeID string }

func (f fakeProofs) SignNodeProof(nodeID, audience string) (string, error) {
	return nodeID + "|" + audience + "|" + f.spiffeID, nil
}

func (fakeProofs) VerifyNodeProof(token, audience string) (string, string, error) {
	parts := strings.Split(token, "|")
	if len(parts) != 3 || parts[1] != audience {
		return "", "", domain.ErrInvalidNodeProof
	}
	return parts[0], parts[2], nil
}

func TestService(t *testing.T) {
	const custom = "spiffe://omnimesh.local/agents/{node_id}"
	tests := []struct {
		name     string
		template string
		signer   string // SPIFFE ID that signs
		says     string // node that the caller says it is
		dest     string
		ok       bool
	}{
		{"own node", "", "spiffe://omnimesh.local/omnimesh/node/node-a", "node-a", "node-b", true},
		{"own node, custom template", custom, "spiffe://omnimesh.local/agents/node-a", "node-a", "node-b", true},
		{"another node", "", "spiffe://omnimesh.local/omnimesh/node/node-a", "node-c", "node-b", false},
		{"signed as a service", "", "spiffe://omnimesh.local/ns/prod/sa/orders", "node-a", "node-b", false},
		{"another trust domain", "", "spiffe://evil.local/omnimesh/node/node-a", "node-a", "node-b", false},
		{"default identity with a custom template", custom, "spiffe://omnimesh.local/omnimesh/node/node-a", "node-a", "node-b", false},
		{"meant for another node", "", "spiffe://omnimesh.local/omnimesh/node/node-a", "node-a", "node-c", false},
		{"node id that changes the path", "", "spiffe://omnimesh.local/omnimesh/node/node-a", "x/../node-a", "node-b", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			receiver, err := New(fakeProofs{}, tt.template, "omnimesh.local", "node-b")
			if err != nil {
				t.Fatal(err)
			}
			// Built directly, because a hostile caller does not check its own node id.
			caller := &Service{proofs: fakeProofs{spiffeID: tt.signer}, nodeID: tt.says}
			proof, err := caller.ProveNode(tt.dest)
			if err != nil {
				t.Fatal(err)
			}
			got, err := receiver.VerifyNode(proof)
			if tt.ok && (err != nil || got != tt.says) {
				t.Errorf("VerifyNode() = %q, %v; want %q", got, err, tt.says)
			}
			if !tt.ok && (!errors.Is(err, domain.ErrInvalidNodeProof) || got != "") {
				t.Errorf("VerifyNode() = %q, %v; want ErrInvalidNodeProof", got, err)
			}
		})
	}
	receiver, _ := New(fakeProofs{}, "", "omnimesh.local", "node-b")
	if _, err := receiver.VerifyNode(""); !errors.Is(err, domain.ErrInvalidNodeProof) {
		t.Errorf("without a proof: %v, want ErrInvalidNodeProof", err)
	}
	if _, err := receiver.ProveNode(""); !errors.Is(err, domain.ErrInvalidNodeID) {
		t.Errorf("without a destination node: %v, want ErrInvalidNodeID", err)
	}
	if _, err := New(fakeProofs{}, "", "", "node-b"); !errors.Is(err, domain.ErrInvalidNodeIdentityTemplate) {
		t.Errorf("without a trust domain: %v, want ErrInvalidNodeIdentityTemplate", err)
	}
}
