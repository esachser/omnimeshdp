// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows && !linux

package procinfo

import "fmt"

func listeningPIDs(uint16) ([]uint64, error) {
	return nil, fmt.Errorf("finding the listening process: %w", ErrNotSupported)
}
