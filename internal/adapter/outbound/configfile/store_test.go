// SPDX-License-Identifier: GPL-3.0-or-later

package configfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"
	"github.com/esachser/omnimeshdp/internal/domain"
	"github.com/esachser/omnimeshdp/internal/port/outbound"
	"google.golang.org/protobuf/proto"
)

func exampleConfig() outbound.SavedConfig {
	return outbound.SavedConfig{
		NodeID:       "node-a",
		ControlPlane: "https://cp:9091",
		CurrentAt:    time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
		Config: &omnimeshv1.ScopeSnapshot{
			Services:   []*omnimeshv1.ServiceInfo{{Namespace: "prod", Name: "<payments> & \u2028 ação", MeshAddr: "100.64.0.1", Port: 443}},
			Namespaces: []*omnimeshv1.NamespaceInfo{{Name: "prod", Subnets: []string{"100.64.0.0/20"}}},
		},
	}
}

// savedStore returns a store with a saved configuration in a new directory.
func savedStore(t *testing.T) *Store {
	t.Helper()
	s := NewStore(filepath.Join(t.TempDir(), "omnimesh", "saved-config.json"))
	if err := s.Save(exampleConfig()); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	return s
}

func TestStore_SaveAndLoad(t *testing.T) {
	s := savedStore(t)
	second := exampleConfig()
	second.CurrentAt = second.CurrentAt.Add(time.Hour)
	if err := s.Save(second); err != nil { // replaces the first one
		t.Fatalf("second Save() error = %v", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.NodeID != second.NodeID || got.ControlPlane != second.ControlPlane || !got.CurrentAt.Equal(second.CurrentAt) || !proto.Equal(got.Config, second.Config) {
		t.Errorf("Load() = %+v, want %+v", got, second)
	}
	entries, err := os.ReadDir(filepath.Dir(s.Path()))
	if err != nil || len(entries) != 1 {
		t.Errorf("directory has %v (error %v), want only the saved file", entries, err)
	}

	for range 2 { // the second time there is nothing to remove
		if err := s.Remove(); err != nil {
			t.Errorf("Remove() error = %v", err)
		}
	}
	if _, err := s.Load(); !errors.Is(err, domain.ErrNoSavedConfig) {
		t.Errorf("Load() after Remove() error = %v, want ErrNoSavedConfig", err)
	}
}

func TestStore_RefusesDamagedFiles(t *testing.T) {
	tests := []struct {
		name   string
		change func(string) string
	}{
		{"cut off", func(s string) string { return s[:len(s)/2] }},
		{"empty", func(string) string { return "" }},
		{"changed", func(s string) string { return strings.Replace(s, "100.64.0.1", "100.64.0.9", 1) }},
		{"other format", func(s string) string { return strings.Replace(s, `"format":1`, `"format":2`, 1) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := savedStore(t)
			before, err := os.ReadFile(s.Path())
			if err != nil {
				t.Fatal(err)
			}
			after := tt.change(string(before))
			if after == string(before) {
				t.Fatal("the test changed nothing")
			}
			if err := os.WriteFile(s.Path(), []byte(after), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Load(); !errors.Is(err, domain.ErrSavedConfigUnusable) {
				t.Errorf("Load() error = %v, want ErrSavedConfigUnusable", err)
			}
		})
	}
}

func TestStore_RefusesFilesOthersCanWrite(t *testing.T) {
	s := savedStore(t)
	letOthersWrite(t, s.Path())
	if _, err := s.Load(); !errors.Is(err, domain.ErrSavedConfigUnusable) || !strings.Contains(err.Error(), "can write to it") {
		t.Errorf("Load() error = %v, want that others can write to the file", err)
	}
	// Saving again replaces the file, and with it who may write.
	if err := s.Save(exampleConfig()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err != nil {
		t.Errorf("Load() after saving again: error = %v", err)
	}
}

// A directory at the path is not a file of the agent.
func TestStore_RefusesOtherThanFiles(t *testing.T) {
	s := NewStore(t.TempDir())
	if _, err := s.Load(); !errors.Is(err, domain.ErrSavedConfigUnusable) {
		t.Errorf("Load() error = %v, want ErrSavedConfigUnusable", err)
	}
}
