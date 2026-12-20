// SPDX-License-Identifier: GPL-3.0-or-later

package procinfo

import (
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
)

func TestListeningPID(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("not supported on " + runtime.GOOS)
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			addr := "127.0.0.1:0"
			if network == "tcp6" {
				addr = "[::1]:0"
			}
			ln, err := net.Listen(network, addr)
			if err != nil {
				t.Skipf("cannot listen on %s: %v", network, err)
			}
			port := uint16(ln.Addr().(*net.TCPAddr).Port)

			pid, err := ListeningPID(port)
			if err != nil {
				t.Fatalf("ListeningPID(%d) error = %v", port, err)
			}
			if pid != uint64(os.Getpid()) {
				t.Errorf("ListeningPID(%d) = %d, want this process %d", port, pid, os.Getpid())
			}

			_ = ln.Close()
			if _, err := ListeningPID(port); !errors.Is(err, ErrNoListener) {
				t.Errorf("after close: error = %v, want ErrNoListener", err)
			}
		})
	}
}

func TestSinglePID(t *testing.T) {
	tests := []struct {
		name    string
		pids    []uint64
		want    uint64
		wantErr error
	}{
		{"none", nil, 0, ErrNoListener},
		{"one", []uint64{42}, 42, nil},
		{"same process on IPv4 and IPv6", []uint64{42, 42}, 42, nil},
		{"pid 0 is ignored", []uint64{0, 42}, 42, nil},
		{"two processes", []uint64{42, 43}, 0, ErrAmbiguousListener},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := singlePID(8080, tt.pids)
			if !errors.Is(err, tt.wantErr) || got != tt.want {
				t.Errorf("singlePID() = %d, %v; want %d, %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
