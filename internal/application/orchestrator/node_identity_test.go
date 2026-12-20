// SPDX-License-Identifier: GPL-3.0-or-later

package orchestrator_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"

	"github.com/esachser/omnimeshdp/internal/application/orchestrator"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
)

// identityTLSProvider is a working TLS provider that reports its own SPIFFE ID.
type identityTLSProvider struct {
	serverTLSProvider
	id string
}

func (p identityTLSProvider) LocalSPIFFEID() (string, error) { return p.id, nil }

// The agent starts only when SPIRE gave it the identity of its configured node.
func TestOrchestrator_ChecksOwnNodeIdentity(t *testing.T) {
	svids := func(context.Context, string, x509bundle.Source, string) (outbound.WorkloadSVIDProvider, io.Closer, error) {
		return &mockWorkloadSVIDProvider{}, io.NopCloser(nil), nil
	}
	tests := []struct {
		name    string
		id      string
		wantErr bool
	}{
		{"own node identity", "spiffe://omnimesh.local/omnimesh/node/node-1", false},
		{"another node's identity", "spiffe://omnimesh.local/omnimesh/node/node-2", true},
		{"the old shared agent identity", "spiffe://omnimesh.local/ns/omnimesh-system/sa/omnimeshdp", true},
		{"foreign trust domain", "spiffe://evil.local/omnimesh/node/node-1", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validTestConfig()
			cfg.ControlPlane.NodeID = "node-1"
			provider := identityTLSProvider{serverTLSProvider{config: &tls.Config{}}, tt.id}
			err := runUntilStarted(t, cfg,
				orchestrator.WithTLSFactory(func(context.Context, string, string) (outbound.TLSConfigProvider, io.Closer, error) {
					return provider, io.NopCloser(nil), nil
				}),
				orchestrator.WithWorkloadSVIDProviderFactory(svids),
			)
			if tt.wantErr != errors.Is(err, domain.ErrNodeIdentityMismatch) {
				t.Fatalf("Run() error = %v, want mismatch %v", err, tt.wantErr)
			}
		})
	}
}
