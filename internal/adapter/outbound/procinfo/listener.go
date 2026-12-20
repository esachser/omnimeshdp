// SPDX-License-Identifier: GPL-3.0-or-later

package procinfo

import (
	"errors"
	"fmt"
)

// ErrNoListener means no process listens on the TCP port.
var ErrNoListener = errors.New("no process listens on the port")

// ErrAmbiguousListener means several processes listen on the TCP port, so none
// can be taken as the service.
var ErrAmbiguousListener = errors.New("several processes listen on the port")

// ListeningPID returns the id of the process that listens on the TCP port, over
// IPv4 or IPv6, in this machine's (or on Linux, this network namespace's) table.
func ListeningPID(port uint16) (uint64, error) {
	pids, err := listeningPIDs(port)
	if err != nil {
		return 0, err
	}
	return singlePID(port, pids)
}

func singlePID(port uint16, pids []uint64) (uint64, error) {
	var found uint64
	for _, pid := range pids {
		if pid == 0 || pid == found {
			continue
		}
		if found != 0 {
			return 0, fmt.Errorf("%w: port %d (processes %d and %d)", ErrAmbiguousListener, port, found, pid)
		}
		found = pid
	}
	if found == 0 {
		return 0, fmt.Errorf("%w: port %d", ErrNoListener, port)
	}
	return found, nil
}

// ListenerFinder implements outbound.ListeningProcessFinder with ListeningPID.
type ListenerFinder struct{}

// ListeningPID returns the id of the process that listens on the TCP port.
func (ListenerFinder) ListeningPID(port uint16) (uint64, error) { return ListeningPID(port) }
