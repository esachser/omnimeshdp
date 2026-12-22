// SPDX-License-Identifier: GPL-3.0-or-later

// Package savedconfig keeps the last configuration from the control plane, so that the
// agent can start with it while the control plane is down (spec/run-start.md).
package savedconfig

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

const (
	// saveDelay collects the changes of a short time into one write.
	saveDelay = 5 * time.Second
	// maxRefreshInterval is how often the saved time is renewed while nothing changes.
	// Without that, a configuration that is old but still current would expire.
	maxRefreshInterval = 10 * time.Minute
	// maxClockSkew is how far in the future a saved time may be. Beyond it the clock
	// was changed, and the age of the configuration is not known.
	maxClockSkew = 5 * time.Minute
)

// Source gives what is to be saved.
type Source struct {
	// Config returns the configuration that is in use.
	Config func() *omnimeshv1.ScopeSnapshot
	// Connected reports whether the control plane keeps it up to date.
	Connected func() bool
}

// Saver saves the configuration of one node and gives it back at the next start.
type Saver struct {
	store        outbound.ConfigStore
	nodeID       string
	controlPlane string
	maxAge       time.Duration
	delay        time.Duration
	refresh      time.Duration
	now          func() time.Time

	wake chan struct{}
	mu   sync.Mutex // also orders writes and removals
	// dirty means that a change is not saved yet.
	dirty bool
	// currentAt is when the control plane last kept the configuration up to date.
	currentAt time.Time
}

// NewSaver returns a Saver for the node nodeID of the given control plane. Load refuses
// a configuration that is older than maxAge.
func NewSaver(store outbound.ConfigStore, nodeID, controlPlane string, maxAge time.Duration) *Saver {
	return &Saver{
		store:        store,
		nodeID:       nodeID,
		controlPlane: controlPlane,
		maxAge:       maxAge,
		delay:        saveDelay,
		refresh:      min(maxRefreshInterval, max(maxAge/4, time.Second)),
		now:          time.Now,
		wake:         make(chan struct{}, 1),
	}
}

// Load returns the saved configuration and its age. Its error wraps
// domain.ErrNoSavedConfig or domain.ErrSavedConfigUnusable when it must not be used.
func (s *Saver) Load() (*omnimeshv1.ScopeSnapshot, time.Duration, error) {
	saved, err := s.store.Load()
	if err != nil {
		return nil, 0, err
	}
	age := s.now().Sub(saved.CurrentAt)
	switch {
	case saved.NodeID != s.nodeID:
		return nil, 0, fmt.Errorf("%w: it belongs to node %q, not %q", domain.ErrSavedConfigUnusable, saved.NodeID, s.nodeID)
	case saved.ControlPlane != s.controlPlane:
		return nil, 0, fmt.Errorf("%w: it came from control plane %q, not %q", domain.ErrSavedConfigUnusable, saved.ControlPlane, s.controlPlane)
	case saved.Config == nil:
		return nil, 0, fmt.Errorf("%w: it is empty", domain.ErrSavedConfigUnusable)
	case age < -maxClockSkew:
		return nil, 0, fmt.Errorf("%w: its time %s is in the future", domain.ErrSavedConfigUnusable, saved.CurrentAt.Format(time.RFC3339))
	case age > s.maxAge:
		return nil, 0, fmt.Errorf("%w: it is %v old, and the limit is %v", domain.ErrSavedConfigUnusable, age.Round(time.Second), s.maxAge)
	}
	return saved.Config, max(age, 0), nil
}

// Changed says that a configuration from the control plane was applied. Run saves it a
// moment later.
func (s *Saver) Changed() {
	s.mu.Lock()
	s.dirty = true
	s.currentAt = s.now()
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Forget removes the saved configuration, because the control plane refuses this node.
func (s *Saver) Forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dirty = false
	if err := s.store.Remove(); err != nil {
		log.Printf("Warning: failed to remove the saved configuration: %v\n", err)
	}
}

// Run saves changes until ctx ends, and then once more if one is not saved yet.
func (s *Saver) Run(ctx context.Context, source Source) {
	refresh := time.NewTicker(s.refresh)
	defer refresh.Stop()
	for {
		select {
		case <-s.wake:
			select {
			case <-time.After(s.delay):
			case <-ctx.Done():
			}
			s.save(source, false)
		case <-refresh.C:
			s.save(source, true)
		case <-ctx.Done():
			s.save(source, source.Connected())
			return
		}
	}
}

// save writes the configuration if it changed, or also to renew its time when renew is
// set and the control plane is connected. A failure does not stop the agent: it is
// tried again with the next change or renewal.
func (s *Saver) save(source Source, renew bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	connected := source.Connected()
	if !s.dirty && !(renew && connected) {
		return
	}
	if connected {
		s.currentAt = s.now()
	}
	err := s.store.Save(outbound.SavedConfig{
		NodeID:       s.nodeID,
		ControlPlane: s.controlPlane,
		CurrentAt:    s.currentAt,
		Config:       source.Config(),
	})
	if err != nil {
		log.Printf("Warning: failed to save the configuration, so this agent could not start during a control plane outage: %v\n", err)
		return
	}
	s.dirty = false
}
