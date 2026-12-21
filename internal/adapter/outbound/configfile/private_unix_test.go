// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package configfile

import (
	"os"
	"path/filepath"
	"testing"
)

func letOthersWrite(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatal(err)
	}
}

func TestSave_OnlyForTheAgent(t *testing.T) {
	s := savedStore(t)
	for path, want := range map[string]os.FileMode{s.Path(): 0o600, filepath.Dir(s.Path()): 0o700} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode of %s = %04o, want %04o", path, got, want)
		}
	}
}

func TestLoad_RefusesFilesOfOtherUsers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can give a file to another user")
	}
	s := savedStore(t)
	if err := os.Chown(s.Path(), 12345, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Error("Load() accepted a file of another user")
	}
}
