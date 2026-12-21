// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"testing"

	"github.com/esachser/omnimeshdp/internal/domain"
)

func TestExpectedNodeSPIFFEID(t *testing.T) {
	tests := []struct {
		name     string
		template string
		td       string
		nodeID   string
		want     string
		wantErr  error
	}{
		{"default template", "", "omnimesh.local", "node-a", "spiffe://omnimesh.local/omnimesh/node/node-a", nil},
		{"kubernetes node name", "", "omnimesh.local", "ip-10-0-1-7.ec2.internal", "spiffe://omnimesh.local/omnimesh/node/ip-10-0-1-7.ec2.internal", nil},
		{"custom template", "spiffe://corp.example/agents/{node_id}", "", "node-a", "spiffe://corp.example/agents/node-a", nil},
		{"node id with a slash", "", "omnimesh.local", "a/../b", "", domain.ErrInvalidNodeID},
		{"empty node id", "", "omnimesh.local", "", "", domain.ErrInvalidNodeID},
		{"template without node id", "spiffe://{trust_domain}/node", "omnimesh.local", "node-a", "", domain.ErrInvalidNodeIdentityTemplate},
		{"template that is not spiffe", "https://{trust_domain}/{node_id}", "omnimesh.local", "node-a", "", domain.ErrInvalidNodeIdentityTemplate},
		{"no trust domain", "", "", "node-a", "", domain.ErrInvalidNodeIdentityTemplate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExpectedNodeSPIFFEID(tt.template, tt.td, tt.nodeID)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("ExpectedNodeSPIFFEID() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// The control plane compares this value exactly, so it must not change on one side only.
func TestServiceProofAudience(t *testing.T) {
	const want = "omnimesh:announce:spiffe://omnimesh.local/omnimesh/node/node-a"
	if got := ServiceProofAudience("spiffe://omnimesh.local/omnimesh/node/node-a"); got != want {
		t.Errorf("ServiceProofAudience() = %q, want %q", got, want)
	}
}
