// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package configfile

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// setAccess replaces the access list of path.
func setAccess(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// letOthersWrite lets the group of all users change the file.
func letOthersWrite(t *testing.T, path string) {
	t.Helper()
	setAccess(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)(A;;0x2;;;BU)")
}

func TestSave_OnlyForTheAgent(t *testing.T) {
	s := savedStore(t)
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	// Windows prints some accounts, such as the built-in Administrator, by a short name.
	own, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;" + user.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	userEntry := strings.TrimPrefix(own.String(), "D:(A;;FA")
	for _, path := range []string{s.Path(), filepath.Dir(s.Path())} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		access := sd.String()
		if n := strings.Count(access, "(A;"); n != 3 || !strings.Contains(access, "D:P") ||
			!strings.Contains(access, ";SY)") || !strings.Contains(access, ";BA)") || !strings.Contains(access, userEntry) {
			t.Errorf("access list of %s = %s, want only SYSTEM, administrators and the agent's user", path, access)
		}
	}
}

// Others may read a file that an administrator prepared, but any right to change it, or
// to change who may, is refused.
func TestLoad_AccessRights(t *testing.T) {
	tests := []struct {
		name, access string
		wantErr      bool
	}{
		{"read", "(A;;FR;;;BU)", false},
		{"denied write", "(D;;FA;;;BG)", false},
		{"append", "(A;;0x4;;;BU)", true},
		{"delete", "(A;;SD;;;BU)", true},
		{"change access", "(A;;WD;;;BU)", true},
		{"take ownership", "(A;;WO;;;BU)", true},
		{"everything", "(A;;FA;;;WD)", true},
	}
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := savedStore(t)
			setAccess(t, s.Path(), "D:P(A;;FA;;;"+user.String()+")"+tt.access)
			if _, err := s.Load(); (err != nil) != tt.wantErr {
				t.Errorf("Load() error = %v, want an error: %v", err, tt.wantErr)
			}
		})
	}
}
