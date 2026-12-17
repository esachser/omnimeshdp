// SPDX-License-Identifier: GPL-3.0-or-later

package procinfo

import (
	"fmt"
	"os"
)

func startTime(pid uint64) (uint64, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, fmt.Errorf("read status of process %d: %w", pid, err)
	}
	ticks, err := parseStatStartTime(string(stat))
	if err != nil {
		return 0, fmt.Errorf("process %d: %w", pid, err)
	}
	return ticks, nil
}
