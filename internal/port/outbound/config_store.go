// SPDX-License-Identifier: GPL-3.0-or-later

package outbound

import (
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
)

// SavedConfig is the configuration of a node at a moment when it was up to date.
type SavedConfig struct {
	NodeID       string
	ControlPlane string // address of the control plane it came from
	// CurrentAt is when the control plane last kept this configuration up to date.
	CurrentAt time.Time
	Config    *omnimeshv1.ScopeSnapshot
}

// ConfigStore keeps the last configuration of the node across restarts, so that the
// agent can start while the control plane is down.
type ConfigStore interface {
	// Save replaces the saved configuration.
	Save(config SavedConfig) error
	// Load returns the saved configuration. The error is domain.ErrNoSavedConfig when
	// there is none, and domain.ErrSavedConfigUnusable when it is damaged or when
	// another user could have changed it.
	Load() (SavedConfig, error)
	// Remove deletes the saved configuration, if there is one.
	Remove() error
}
