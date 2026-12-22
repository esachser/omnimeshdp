// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"fmt"
	"strings"
	"time"

	"github.com/esachser/omnimeshdp/internal/domain"
)

// DefaultNodeIdentityTemplate is the SPIFFE ID a node's agent holds (RFC-0007 in
// omnimeshcontrol). It lies outside the ns/<namespace>/sa/<service> paths of
// services, so a node is never mistaken for a service.
const DefaultNodeIdentityTemplate = "spiffe://{trust_domain}/omnimesh/node/{node_id}"

// ExpectedNodeSPIFFEID fills template (DefaultNodeIdentityTemplate when empty)
// with trustDomain and nodeID. The control plane accepts an agent only if it
// presents this identity.
func ExpectedNodeSPIFFEID(template, trustDomain, nodeID string) (string, error) {
	if err := ValidateNodeID(nodeID); err != nil {
		return "", err
	}
	if template == "" {
		template = DefaultNodeIdentityTemplate
	}
	if !strings.HasPrefix(template, "spiffe://") || strings.Count(template, "{node_id}") != 1 {
		return "", fmt.Errorf("%w: node SPIFFE ID template %q must start with spiffe:// and contain {node_id} once", domain.ErrInvalidNodeIdentityTemplate, template)
	}
	if strings.Contains(template, "{trust_domain}") && trustDomain == "" {
		return "", fmt.Errorf("%w: node SPIFFE ID template %q needs a trust domain", domain.ErrInvalidNodeIdentityTemplate, template)
	}
	id := strings.ReplaceAll(template, "{trust_domain}", trustDomain)
	return strings.Replace(id, "{node_id}", nodeID, 1), nil
}

// ServiceProofAudience returns the audience of the JWT-SVIDs with which the node that
// holds nodeSPIFFEID proves the services it announces. The control plane requires
// exactly this value (NodeServiceInfo.identity_token in its agent.proto), so a token
// taken from one node is of no use to another.
func ServiceProofAudience(nodeSPIFFEID string) string {
	return "omnimesh:announce:" + nodeSPIFFEID
}

const (
	// NodeProofLifetime is how long the proof that a tunnel comes from a node is valid.
	// Each tunnel gets a new one.
	NodeProofLifetime = time.Minute
	// NodeProofClockSkew is how much the clocks of two nodes may differ.
	NodeProofClockSkew = time.Minute
)

// NodeProofAudience returns the audience (RFC 7519 section 4.1.3) of the proofs that callers send to the agent of
// nodeID, so a proof sent to one node is of no use at another.
func NodeProofAudience(nodeID string) string {
	return "omnimesh:tunnel:" + nodeID
}

// ValidateNodeID reports whether id can be used as a node id: 1 to 253 letters,
// digits, '.', '-' or '_', and not "." or "..". The control plane applies the same
// rule, so an id cannot change the path of a SPIFFE ID.
func ValidateNodeID(id string) error {
	if id == "" || len(id) > 253 || id == "." || id == ".." {
		return fmt.Errorf("%w: %q", domain.ErrInvalidNodeID, id)
	}
	for _, r := range id {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_'
		if !ok {
			return fmt.Errorf("%w: %q has %q; use letters, digits, '.', '-' or '_'", domain.ErrInvalidNodeID, id, r)
		}
	}
	return nil
}
