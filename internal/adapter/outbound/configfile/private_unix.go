// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package configfile

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
)

// DefaultPath returns where the configuration is saved when no path is configured.
func DefaultPath() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/OmnimeshDP/saved-config.json"
	}
	return "/var/lib/omnimeshdp/saved-config.json"
}

// makePrivateDir creates dir for the agent's user only. An existing one is kept as it
// is, because checkPrivate looks at the file itself.
func makePrivateDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

// createPrivate creates a new file that only the agent's user can read and write.
func createPrivate(dir, pattern string) (*os.File, error) {
	return os.CreateTemp(dir, pattern) // mode 0600
}

// checkPrivate returns an error when another user, except root, could have written f.
func checkPrivate(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("its owner is not known")
	}
	if owner := int(stat.Uid); owner != 0 && owner != os.Geteuid() {
		return fmt.Errorf("it belongs to user %d, not to the agent's user or root", owner)
	}
	if mode := info.Mode().Perm(); mode&0o022 != 0 {
		return fmt.Errorf("other users can write to it (mode %04o)", mode)
	}
	return nil
}
