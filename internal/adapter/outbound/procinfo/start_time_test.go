// SPDX-License-Identifier: GPL-3.0-or-later

package procinfo

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestMain lets the test binary act as a child process that waits for its input to close.
func TestMain(m *testing.M) {
	if os.Getenv("PROCINFO_TEST_CHILD") == "1" {
		_, _ = os.Stdin.Read(make([]byte, 1))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestStartTime(t *testing.T) {
	own, err := StartTime(uint64(os.Getpid()))
	if err != nil {
		t.Fatalf("StartTime(own) error = %v", err)
	}
	time.Sleep(50 * time.Millisecond) // Linux counts in steps of 10 ms

	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), "PROCINFO_TEST_CHILD=1")
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe() error = %v", err)
	}
	if err := child.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	first, err := StartTime(uint64(child.Process.Pid))
	if err != nil {
		t.Fatalf("StartTime(child) error = %v", err)
	}
	second, err := StartTime(uint64(child.Process.Pid))
	if err != nil {
		t.Fatalf("StartTime(child) error = %v", err)
	}
	if first != second {
		t.Errorf("the start time changed from %d to %d", first, second)
	}
	if first <= own {
		t.Errorf("child start time %d is not after its parent's %d", first, own)
	}

	// After the process ends, Windows keeps its record, start time included, while
	// any program still holds a handle to it, such as an antivirus scanner. The id
	// is not reused meanwhile, so that is harmless and not checked here.
	_ = stdin.Close()
	if err := child.Wait(); err != nil {
		t.Fatalf("wait for child: %v", err)
	}
}

func TestParseStatStartTime(t *testing.T) {
	const tail = " S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 98765 20 21"
	tests := []struct {
		name    string
		stat    string
		want    uint64
		wantErr bool
	}{
		{"simple name", "42 (bash)" + tail, 98765, false},
		{"name with spaces and parentheses", "42 (a) S 1 (b c)" + tail, 98765, false},
		{"empty", "", 0, true},
		{"too short", "42 (bash) S 1 2", 0, true},
		{"not a number", "42 (bash) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 x", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseStatStartTime(tt.stat)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("parseStatStartTime() = %d, %v; want %d, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
