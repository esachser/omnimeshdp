// SPDX-License-Identifier: GPL-3.0-or-later

package savedconfig

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
)

// memoryStore is a ConfigStore that counts writes.
type memoryStore struct {
	mu     sync.Mutex
	saved  *outbound.SavedConfig
	writes int
	err    error
}

func (m *memoryStore) Save(config outbound.SavedConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	if m.err == nil {
		m.saved = &config
	}
	return m.err
}

func (m *memoryStore) Load() (outbound.SavedConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.saved == nil {
		return outbound.SavedConfig{}, domain.ErrNoSavedConfig
	}
	return *m.saved, nil
}

func (m *memoryStore) Remove() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saved = nil
	return nil
}

func (m *memoryStore) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.writes
}

func TestSaver_Load(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	good := outbound.SavedConfig{NodeID: "node-a", ControlPlane: "https://cp:9091", CurrentAt: now.Add(-time.Hour), Config: &omnimeshv1.ScopeSnapshot{}}
	tests := []struct {
		name    string
		change  func(*outbound.SavedConfig)
		wantErr error
	}{
		{"usable", func(*outbound.SavedConfig) {}, nil},
		{"just inside the limit", func(c *outbound.SavedConfig) { c.CurrentAt = now.Add(-24 * time.Hour) }, nil},
		{"too old", func(c *outbound.SavedConfig) { c.CurrentAt = now.Add(-24*time.Hour - time.Second) }, domain.ErrSavedConfigUnusable},
		{"small clock difference", func(c *outbound.SavedConfig) { c.CurrentAt = now.Add(time.Minute) }, nil},
		{"from the future", func(c *outbound.SavedConfig) { c.CurrentAt = now.Add(time.Hour) }, domain.ErrSavedConfigUnusable},
		{"without a time", func(c *outbound.SavedConfig) { c.CurrentAt = time.Time{} }, domain.ErrSavedConfigUnusable},
		{"of another node", func(c *outbound.SavedConfig) { c.NodeID = "node-b" }, domain.ErrSavedConfigUnusable},
		{"of another control plane", func(c *outbound.SavedConfig) { c.ControlPlane = "https://other:9091" }, domain.ErrSavedConfigUnusable},
		{"empty", func(c *outbound.SavedConfig) { c.Config = nil }, domain.ErrSavedConfigUnusable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			saved := good
			tt.change(&saved)
			s := NewSaver(&memoryStore{saved: &saved}, "node-a", "https://cp:9091", 24*time.Hour)
			s.now = func() time.Time { return now }
			config, age, err := s.Load()
			if !errors.Is(err, tt.wantErr) || (config != nil) != (tt.wantErr == nil) || age < 0 {
				t.Errorf("Load() = %v, %v, %v, want error %v", config, age, err, tt.wantErr)
			}
		})
	}
	if _, _, err := NewSaver(&memoryStore{}, "node-a", "", time.Hour).Load(); !errors.Is(err, domain.ErrNoSavedConfig) {
		t.Errorf("Load() without a file: error = %v, want ErrNoSavedConfig", err)
	}
}

func TestSaver_Run(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &memoryStore{}
		s := NewSaver(store, "node-a", "https://cp:9091", 24*time.Hour)
		var connected atomic.Bool
		connected.Store(true)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.Run(ctx, Source{Config: func() *omnimeshv1.ScopeSnapshot { return &omnimeshv1.ScopeSnapshot{} }, Connected: connected.Load})
		}()
		expect := func(step string, writes int, currentAt time.Time) {
			t.Helper()
			synctest.Wait()
			if n := store.count(); n != writes {
				t.Fatalf("%s: %d writes, want %d", step, n, writes)
			}
			if saved, _ := store.Load(); !saved.CurrentAt.Equal(currentAt) {
				t.Errorf("%s: saved as current at %v, want %v", step, saved.CurrentAt, currentAt)
			}
		}

		start := time.Now()
		time.Sleep(time.Second)
		expect("nothing changed", 0, time.Time{})
		for range 100 {
			s.Changed()
		}
		time.Sleep(saveDelay)
		expect("many changes are one write", 1, start.Add(6*time.Second))

		// While connected the time is renewed, because the configuration is current.
		time.Sleep(maxRefreshInterval)
		expect("renewed", 2, start.Add(maxRefreshInterval))

		// Without the control plane the time stays, so that the configuration ages.
		connected.Store(false)
		time.Sleep(5 * maxRefreshInterval)
		expect("disconnected", 2, start.Add(maxRefreshInterval))

		// A failed write is tried again.
		connected.Store(true)
		store.mu.Lock()
		store.err = errors.New("disk full")
		store.mu.Unlock()
		s.Changed()
		time.Sleep(saveDelay)
		synctest.Wait()
		store.mu.Lock()
		store.err = nil
		failed := store.writes
		store.mu.Unlock()
		connected.Store(false) // the change is still unsaved
		changedAt := time.Now().Add(-saveDelay)
		time.Sleep(maxRefreshInterval)
		expect("after a failed write", failed+1, changedAt.Add(saveDelay))

		// A change right before the agent stops is not lost.
		s.Changed()
		stoppedAt := time.Now()
		synctest.Wait()
		cancel()
		<-done
		expect("stopped", failed+2, stoppedAt)
	})
}

// What a refused node had must not come back with the last save.
func TestSaver_Forget(t *testing.T) {
	store := &memoryStore{saved: &outbound.SavedConfig{}}
	s := NewSaver(store, "node-a", "", time.Hour)
	s.Changed()
	s.Forget()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Run(ctx, Source{Config: func() *omnimeshv1.ScopeSnapshot { return &omnimeshv1.ScopeSnapshot{} }, Connected: func() bool { return false }})
	if store.saved != nil {
		t.Error("the configuration of a refused node was saved again")
	}
}
