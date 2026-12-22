// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package configfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// writeAccess are the rights that let a user change a file or who may change it.
const writeAccess = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.DELETE |
	windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

// DefaultPath returns where the configuration is saved when no path is configured.
func DefaultPath() string {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		dir = `C:\ProgramData`
	}
	return filepath.Join(dir, "OmnimeshDP", "saved-config.json")
}

// makePrivateDir creates dir for the agent's user and administrators only. An existing
// one is kept as it is, because checkPrivate looks at the file itself.
func makePrivateDir(dir string) error {
	if _, err := os.Stat(dir); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return restrict(dir, "OICI") // files created in it inherit this
}

// createPrivate creates a new file that only the agent's user and administrators can
// read and write. It is restricted while it is still empty.
func createPrivate(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := restrict(f.Name(), ""); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}

// restrict gives full access to SYSTEM, administrators and the agent's user, and to
// nobody else. inherit is the inheritance flag for directories.
func restrict(path, inherit string) error {
	user, err := currentUser()
	if err != nil {
		return err
	}
	sddl := fmt.Sprintf("D:P(A;%[1]s;FA;;;SY)(A;%[1]s;FA;;;BA)(A;%[1]s;FA;;;%[2]s)", inherit, user)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build access list: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("build access list: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("restrict access to %s: %w", path, err)
	}
	return nil
}

func currentUser() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("find the agent's user: %w", err)
	}
	return user.User.Sid, nil
}

// checkPrivate returns an error when someone other than SYSTEM, administrators and the
// agent's user could have written f.
func checkPrivate(f *os.File) error {
	user, err := currentUser()
	if err != nil {
		return err
	}
	trusted := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(user) || sid.IsWellKnown(windows.WinLocalSystemSid) ||
			sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}

	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read its access list: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read its owner: %w", err)
	}
	if !trusted(owner) {
		return fmt.Errorf("it belongs to %s, not to the agent's user or administrators", owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read its access list: %w", err)
	}
	if dacl == nil {
		return errors.New("everyone can write to it")
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read its access list: %w", err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("its access list has an entry of unknown type %d", ace.Header.AceType)
		}
		if ace.Mask&writeAccess == 0 {
			continue
		}
		if sid := aceSID(ace); !trusted(sid) {
			return fmt.Errorf("%s can write to it", sid)
		}
	}
	return nil
}

// aceSID returns the user or group that an access list entry is for.
func aceSID(ace *windows.ACCESS_ALLOWED_ACE) *windows.SID {
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart))
}
