// SPDX-License-Identifier: GPL-3.0-or-later

package outbound

import (
	"context"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// ControlPlaneClient defines the contract for communicating with the OmniMesh Control Plane.
type ControlPlaneClient interface {
	// Connect establishes the gRPC client connection and bidirectional agent stream.
	Connect(ctx context.Context) error

	// RegisterAndGetSnapshot sends node registration and receives the initial ScopeSnapshot.
	RegisterAndGetSnapshot(ctx context.Context, reg *model.NodeRegistration) (*omnimeshv1.ScopeSnapshot, error)

	// SendUpdateServices sends updated deployed service definitions to the control plane.
	SendUpdateServices(ctx context.Context, services []model.NodeServiceInfo) error

	// SendServiceUpdates sends added and removed service definitions to the control plane.
	SendServiceUpdates(ctx context.Context, added, removed []model.NodeServiceInfo) error

	// SendHealthReport sends a service health status report to the control plane.
	SendHealthReport(ctx context.Context, report *omnimeshv1.HealthReport) error

	// ConfirmConfig tells the control plane that every message received so far is
	// applied. applyErr says why the configuration is not fully in effect, or is nil.
	// It does nothing when the control plane expects no confirmation.
	ConfirmConfig(ctx context.Context, applyErr error) error

	// StreamUpdates continuously consumes incoming ScopeUpdate messages until context completion.
	// It returns domain.ErrConfigMissed when a message is missing. The caller must then
	// connect again to get a new ScopeSnapshot.
	StreamUpdates(ctx context.Context, onUpdate func(*omnimeshv1.ScopeUpdate)) error

	// Run executes registration and streaming as a single combined workflow.
	Run(ctx context.Context, reg *model.NodeRegistration) error

	// Close terminates the gRPC connection and stream.
	Close() error
}
