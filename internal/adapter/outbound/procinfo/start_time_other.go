// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows && !linux && !darwin

package procinfo

func startTime(uint64) (uint64, error) {
	return 0, ErrNotSupported
}
