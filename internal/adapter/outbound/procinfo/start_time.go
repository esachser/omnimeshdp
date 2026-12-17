// SPDX-License-Identifier: GPL-3.0-or-later

// Package procinfo reads facts about local processes from the operating system.
package procinfo

import "errors"

// ErrNotSupported is returned on platforms where the start time cannot be read.
var ErrNotSupported = errors.New("process start time is not supported on this platform")

// StartTime returns a number that tells apart two processes that had the same id at
// different times. It stays the same while the process runs. Its unit depends on the
// platform, so compare it only for equality, and only between reads on one boot.
func StartTime(pid uint64) (uint64, error) {
	return startTime(pid)
}
