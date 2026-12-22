// SPDX-License-Identifier: GPL-3.0-or-later

// Package nodeidentity proves to other agents on which node this agent runs, and checks
// their proofs (RFC-0007 in omnimeshcontrol, roadmap E04-10).
package nodeidentity

import (
	"fmt"

	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/inbound"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// Service implements inbound.NodeProver and inbound.NodeVerifier for one node.
type Service struct {
	proofs                outbound.NodeProofProvider
	nodeID                string
	template, trustDomain string
}

var (
	_ inbound.NodeProver   = (*Service)(nil)
	_ inbound.NodeVerifier = (*Service)(nil)
)

// New returns the Service of the node nodeID. template and trustDomain define the SPIFFE
// IDs of all nodes, see model.ExpectedNodeSPIFFEID.
func New(proofs outbound.NodeProofProvider, template, trustDomain, nodeID string) (*Service, error) {
	if _, err := model.ExpectedNodeSPIFFEID(template, trustDomain, nodeID); err != nil {
		return nil, err
	}
	return &Service{proofs: proofs, nodeID: nodeID, template: template, trustDomain: trustDomain}, nil
}

// ProveNode returns a proof of this node for the agent of destNodeID.
func (s *Service) ProveNode(destNodeID string) (string, error) {
	if err := model.ValidateNodeID(destNodeID); err != nil {
		return "", fmt.Errorf("prove this node: destination: %w", err)
	}
	return s.proofs.SignNodeProof(s.nodeID, model.NodeProofAudience(destNodeID))
}

// VerifyNode returns the node that proof names, if the agent of that node signed it for
// this node.
func (s *Service) VerifyNode(proof string) (string, error) {
	if proof == "" {
		return "", fmt.Errorf("%w: there is none", domain.ErrInvalidNodeProof)
	}
	nodeID, spiffeID, err := s.proofs.VerifyNodeProof(proof, model.NodeProofAudience(s.nodeID))
	if err != nil {
		return "", err
	}
	want, err := model.ExpectedNodeSPIFFEID(s.template, s.trustDomain, nodeID)
	if err != nil {
		return "", fmt.Errorf("%w: %w", domain.ErrInvalidNodeProof, err)
	}
	if spiffeID != want {
		return "", fmt.Errorf("%w: it names node %q but %s signed it", domain.ErrInvalidNodeProof, nodeID, spiffeID)
	}
	return nodeID, nil
}
