// SPDX-License-Identifier: GPL-3.0-or-later

package orchestrator_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/esachser/omnimeshdp/internal/application/orchestrator"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/domain/model"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
)

// serverTLSProvider returns the given server configuration and error.
type serverTLSProvider struct {
	config *tls.Config
	err    error
}

func (p serverTLSProvider) GetTLSConfig() (*tls.Config, error) { return &tls.Config{}, nil }

func (p serverTLSProvider) GetServerTLSConfig() (*tls.Config, error) { return p.config, p.err }

func (serverTLSProvider) SignNodeProof(string, string) (string, error) { return "", nil }

func (serverTLSProvider) VerifyNodeProof(string, string) (string, string, error) {
	return "", "", domain.ErrInvalidNodeProof
}

// noProofTLSProvider cannot prove the node to other agents.
type noProofTLSProvider struct{}

func (noProofTLSProvider) GetTLSConfig() (*tls.Config, error) { return &tls.Config{}, nil }

func (noProofTLSProvider) GetServerTLSConfig() (*tls.Config, error) { return &tls.Config{}, nil }

// clientOnlyTLSProvider cannot give a server configuration.
type clientOnlyTLSProvider struct{}

func (clientOnlyTLSProvider) GetTLSConfig() (*tls.Config, error) { return &tls.Config{}, nil }

// With SPIRE enabled, the agent must refuse to start rather than carry traffic in
// plain text.
func TestOrchestrator_FailsClosedWithoutTLS(t *testing.T) {
	workingTLS := serverTLSProvider{config: &tls.Config{}}
	workingSVIDs := func(context.Context, string, x509bundle.Source, string) (outbound.WorkloadSVIDProvider, io.Closer, error) {
		return &mockWorkloadSVIDProvider{}, io.NopCloser(nil), nil
	}

	tests := []struct {
		name        string
		tls         outbound.TLSConfigProvider
		svidFactory orchestrator.WorkloadSVIDProviderFactory
		address     string
	}{
		{"workload identity API unreachable", workingTLS,
			func(context.Context, string, x509bundle.Source, string) (outbound.WorkloadSVIDProvider, io.Closer, error) {
				return nil, nil, errors.New("connection refused")
			}, ""},
		{"no workload identity API", workingTLS, nil, ""},
		{"server TLS fails", serverTLSProvider{err: errors.New("no certificate")}, workingSVIDs, ""},
		{"no server TLS", serverTLSProvider{}, workingSVIDs, ""},
		{"provider without server TLS", clientOnlyTLSProvider{}, workingSVIDs, ""},
		{"provider that cannot prove the node", noProofTLSProvider{}, workingSVIDs, ""},
		{"control plane over http", workingTLS, workingSVIDs, "http://127.0.0.1:9091"},
		{"control plane without a scheme", workingTLS, workingSVIDs, "127.0.0.1:9091"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validTestConfig()
			if tt.address != "" {
				cfg.ControlPlane.Address = tt.address
			}
			err := runUntilStarted(t, cfg,
				orchestrator.WithTLSFactory(func(context.Context, string, string) (outbound.TLSConfigProvider, io.Closer, error) {
					return tt.tls, io.NopCloser(nil), nil
				}),
				orchestrator.WithWorkloadSVIDProviderFactory(tt.svidFactory),
			)
			if !errors.Is(err, domain.ErrSpireConnectionFailed) {
				t.Errorf("Run() error = %v, want ErrSpireConnectionFailed", err)
			}
		})
	}
}

// With SPIRE disabled on purpose, plain text stays possible for development.
func TestOrchestrator_PlainTextWhenSpireDisabled(t *testing.T) {
	cfg := validTestConfig()
	cfg.Spire.Disabled = true
	cfg.ControlPlane.Address = "http://127.0.0.1:9091"
	if err := runUntilStarted(t, cfg); err != nil {
		t.Errorf("Run() error = %v, want it to start", err)
	}
}

// runUntilStarted runs an orchestrator with mocks. It returns the error of Run, or nil
// if the agent is still running after it reached the control plane.
func runUntilStarted(t *testing.T, cfg *model.AppConfig, options ...orchestrator.Option) error {
	t.Helper()
	mockCP := &mockControlPlaneClient{}
	options = append([]orchestrator.Option{
		orchestrator.WithConfig(cfg),
		orchestrator.WithProcessorFactory(func(string, []string, uint16) (outbound.PacketProcessor, error) {
			return &mockPacketProcessor{}, nil
		}),
		orchestrator.WithControlPlaneClientFactory(func(string, outbound.TLSConfigProvider) outbound.ControlPlaneClient {
			return mockCP
		}),
		orchestrator.WithListenerOpener(func(_, address string) (net.Listener, error) {
			return newMockListener(address), nil
		}),
	}, options...)
	orch := orchestrator.NewOrchestrator(options...)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- orch.Run(ctx) }()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		select {
		case err := <-errCh:
			return err
		case <-time.After(5 * time.Millisecond):
		}
		mockCP.mu.Lock()
		streaming := mockCP.streamUpdatesCalled
		mockCP.mu.Unlock()
		if streaming {
			cancel()
			<-errCh
			return nil
		}
	}
	t.Fatal("the agent neither failed nor reached the control plane in 5 seconds")
	return nil
}
