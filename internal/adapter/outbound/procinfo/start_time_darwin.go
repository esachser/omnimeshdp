// SPDX-License-Identifier: GPL-3.0-or-later

package procinfo

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func startTime(pid uint64) (uint64, error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
	if err != nil {
		return 0, fmt.Errorf("query process %d: %w", pid, err)
	}
	start := info.Proc.P_starttime
	return uint64(start.Sec)*1_000_000 + uint64(start.Usec), nil
}
