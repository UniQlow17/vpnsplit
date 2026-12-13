//go:build windows

package config

import (
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A directory in the user's own temp folder is owned by the user and lists
// them in its DACL: it must never pass for the protected journal directory.
func TestCheckProtectedDirRejectsUserDir(t *testing.T) {
	if err := checkProtectedDir(t.TempDir()); err == nil {
		t.Error("a user-controlled directory was accepted as the protected journal directory")
	}
}

func TestCheckProtectedDirRejectsMissing(t *testing.T) {
	if err := checkProtectedDir(t.TempDir() + `\nope`); err == nil {
		t.Error("expected error")
	}
}

func TestCreateProtectedDirDeniedOwnerNeverUsesDefault(t *testing.T) {
	calls := 0
	err := createProtectedDirWith(t.TempDir()+`\journal`, func(_ *uint16, sa *windows.SecurityAttributes) error {
		calls++
		sd := (*windows.SECURITY_DESCRIPTOR)(sa.SecurityDescriptor)
		sid, _, err := sd.Owner()
		if err != nil || sid == nil {
			t.Fatalf("creation without explicit owner: %v", err)
		}
		trusted, err := trustedSIDs()
		if err != nil || !inSIDs(sid, trusted) {
			t.Fatalf("untrusted owner: %v", err)
		}
		return windows.ERROR_INVALID_OWNER
	})
	if calls != 2 || !errors.Is(err, windows.ERROR_INVALID_OWNER) {
		t.Fatalf("calls=%d, err=%v", calls, err)
	}
}

func TestCreateProtectedDirAndReopen(t *testing.T) {
	if !isElevated() {
		t.Skip("requires elevated administrator or SYSTEM")
	}
	path := t.TempDir() + `\journal`
	if err := createProtectedDir(path); err != nil {
		t.Fatal(err)
	}
	if err := checkProtectedDir(path); err != nil {
		t.Fatal(err)
	}
	if err := createProtectedDir(path); !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		t.Fatalf("existing: %v", err)
	}
}

func TestHistoricalDefaultOwnerFallback(t *testing.T) {
	// Reproduce the old fallback using the actual token default owner.
	path := t.TempDir() + `\journal`
	p, _ := windows.UTF16PtrFromString(path)
	sd, err := windows.SecurityDescriptorFromString(protectedSDDL)
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(p, &sa); err != nil {
		t.Fatal(err)
	}
	// The historical DACL excludes the user even though the user owns it.
	// Restore inheritance after inspection so TempDir cleanup can enumerate it.
	t.Cleanup(func() {
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION,
			nil, nil, nil, nil); err != nil {
			t.Errorf("restore temporary directory DACL: %v", err)
		}
	})
	actual, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	sid, _, err := actual.Owner()
	if err != nil {
		t.Fatal(err)
	}
	trusted, _ := trustedSIDs()
	if inSIDs(sid, trusted) {
		t.Skip("token defaults to trusted owner; historical failure needs a user default owner")
	}
	if err := checkProtectedDir(path); err == nil {
		t.Fatal("historical fallback unexpectedly accepted")
	}
}

func TestCheckProtectedDirRejectsUnsafeACL(t *testing.T) {
	if !isElevated() {
		t.Skip("requires elevated administrator or SYSTEM")
	}
	path := t.TempDir() + `\journal`
	p, _ := windows.UTF16PtrFromString(path)
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(p, &sa); err != nil {
		t.Fatal(err)
	}
	if err := checkProtectedDir(path); err == nil {
		t.Fatal("unsafe ACL accepted")
	}
}
