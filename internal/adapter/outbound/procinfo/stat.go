// SPDX-License-Identifier: GPL-3.0-or-later

package procinfo

import (
	"fmt"
	"strconv"
	"strings"
)

// parseStatStartTime returns field 22 of /proc/<pid>/stat, the start time in clock
// ticks since boot. Field 2 is the program name in parentheses. It may contain spaces
// and parentheses, so the fields are counted from the last closing parenthesis.
func parseStatStartTime(stat string) (uint64, error) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, fmt.Errorf("unexpected stat format")
	}
	fields := strings.Fields(stat[end+1:]) // starts at field 3
	const index = 22 - 3
	if len(fields) <= index {
		return 0, fmt.Errorf("unexpected stat format: %d fields after the name", len(fields))
	}
	ticks, err := strconv.ParseUint(fields[index], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse start time: %w", err)
	}
	return ticks, nil
}
