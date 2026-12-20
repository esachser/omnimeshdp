// SPDX-License-Identifier: GPL-3.0-or-later

package procinfo

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const (
	tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	// Row sizes of MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID, and where the
	// local port and the owning process id sit in them.
	tcp4RowSize, tcp4PortOffset, tcp4PIDOffset = 24, 8, 20
	tcp6RowSize, tcp6PortOffset, tcp6PIDOffset = 56, 20, 52
)

func listeningPIDs(port uint16) ([]uint64, error) {
	var pids []uint64
	for _, family := range []struct {
		af                       uint32
		rowSize, portOff, pidOff int
	}{
		{windows.AF_INET, tcp4RowSize, tcp4PortOffset, tcp4PIDOffset},
		{windows.AF_INET6, tcp6RowSize, tcp6PortOffset, tcp6PIDOffset},
	} {
		buf, err := tcpListenerTable(family.af)
		if err != nil {
			return nil, err
		}
		if len(buf) < 4 {
			continue
		}
		n := int(binary.LittleEndian.Uint32(buf[:4]))
		for i := 0; i < n; i++ {
			row := 4 + i*family.rowSize
			if row+family.rowSize > len(buf) {
				break
			}
			// The port is in network byte order in the low 16 bits.
			p := binary.BigEndian.Uint16(buf[row+family.portOff : row+family.portOff+2])
			if p == port {
				pids = append(pids, uint64(binary.LittleEndian.Uint32(buf[row+family.pidOff:row+family.pidOff+4])))
			}
		}
	}
	return pids, nil
}

func tcpListenerTable(af uint32) ([]byte, error) {
	var size uint32
	// The table can grow between the two calls, so retry a few times.
	for attempt := 0; attempt < 4; attempt++ {
		var buf []byte
		var ptr uintptr
		if size > 0 {
			buf = make([]byte, size)
			ptr = uintptr(unsafe.Pointer(&buf[0]))
		}
		r, _, _ := procGetExtendedTCPTable.Call(ptr, uintptr(unsafe.Pointer(&size)), 0, uintptr(af), tcpTableOwnerPIDListener, 0)
		switch windows.Errno(r) {
		case 0:
			return buf[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			continue
		default:
			return nil, fmt.Errorf("GetExtendedTcpTable(af=%d): %w", af, windows.Errno(r))
		}
	}
	return nil, fmt.Errorf("GetExtendedTcpTable(af=%d): table kept growing", af)
}
