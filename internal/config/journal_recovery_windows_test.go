//go:build windows

package config

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestQuarantineDirectoryHandlePreservesFiles(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "journal")
	archive := filepath.Join(root, "archive")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	write(t, source, stateFile, "untrusted journal")
	h, err := openRecoveryDirectory(source)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	oldLock, err := acquireRecoveryOwner(filepath.Join(source, lockFile))
	if err != nil {
		t.Fatal(err)
	}
	defer oldLock.Close()
	if err := renameDirectoryHandle(h, archive); err == nil {
		t.Fatal("directory with a live lock was renamed")
	}
	if err := unlockFile(oldLock); err != nil {
		t.Fatal(err)
	}
	if err := oldLock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := renameDirectoryHandle(h, archive); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(source); !os.IsNotExist(err) {
		t.Fatalf("old path exists: %v", err)
	}
	if got := readStr(t, filepath.Join(archive, stateFile)); got != "untrusted journal" {
		t.Fatal(got)
	}
	// A concurrent claimant at the target must not be replaced.
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := renameDirectoryHandle(h, source); err == nil {
		t.Fatal("existing target was replaced")
	}
}

func TestRecoveryRefusesLiveJournalOwner(t *testing.T) {
	dir := t.TempDir()
	held, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if f, err := acquireRecoveryOwner(filepath.Join(dir, lockFile)); !errors.Is(err, ErrLocked) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("live owner ignored: %v", err)
	}
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	f, err := acquireRecoveryOwner(filepath.Join(dir, lockFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockDir(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("recovery owner is not exclusive: %v", err)
	}
	unlockFile(f)
	f.Close()
	missing := filepath.Join(dir, "missing.lock")
	f, err = acquireRecoveryOwner(missing)
	if err != nil {
		t.Fatal(err)
	}
	unlockFile(f)
	f.Close()
}

func TestRecoveryRefusesJunction(t *testing.T) {
	target := t.TempDir()
	write(t, target, stateFile, "keep")
	link := filepath.Join(t.TempDir(), "journal")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("junction unavailable: %v %s", err, out)
	}
	if h, err := openRecoveryDirectory(link); err == nil {
		windows.CloseHandle(h)
		t.Fatal("junction accepted")
	}
	if _, err := recoverJournalDirectory(link); err == nil {
		t.Fatal("junction recovered")
	}
	if readStr(t, filepath.Join(target, stateFile)) != "keep" {
		t.Fatal("junction target changed")
	}
}

func TestAutomaticJournalDirectoryRecovery(t *testing.T) {
	if !isElevated() {
		t.Skip("requires elevated administrator or SYSTEM")
	}
	root := t.TempDir()
	source := filepath.Join(root, "journal")
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// An explicit user owner reproduces the historical fallback even when
	// the elevated token itself defaults to Administrators.
	sd, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + protectedSDDL + "(A;OICI;GR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := windows.UTF16PtrFromString(source)
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(p, &sa); err != nil {
		t.Fatal(err)
	}
	write(t, source, stateFile, "not trusted")
	lock, err := recoverJournalDirectory(source)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if err := checkProtectedDir(source); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(filepath.Join(source+"-recovery", "quarantine-*"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives: %v %v", archives, err)
	}
	if readStr(t, filepath.Join(archives[0], stateFile)) != "not trusted" {
		t.Fatal("old content changed")
	}
	if _, err := os.Lstat(filepath.Join(source, stateFile)); !os.IsNotExist(err) {
		t.Fatal("untrusted journal imported")
	}
	if note := directoryRecoveryWarning(source); !strings.Contains(note, archives[0]) {
		t.Fatalf("missing archive notice: %q", note)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	again, err := recoverJournalDirectory(source)
	if err != nil {
		t.Fatal(err)
	}
	again.Release()
	archives, _ = filepath.Glob(filepath.Join(source+"-recovery", "quarantine-*"))
	if len(archives) != 1 {
		t.Fatalf("repeat recovery archived healthy directory: %v", archives)
	}
}

// Exercise the full filesystem transaction without requiring permission to
// assign SYSTEM/Administrators ownership. Only ACL creation/validation is fake.
func TestRecoveryTransactionAndCreationFailure(t *testing.T) {
	for _, failCreation := range []bool{false, true} {
		t.Run(fmt.Sprint(failCreation), func(t *testing.T) {
			source := filepath.Join(t.TempDir(), "journal")
			if err := os.Mkdir(source, 0700); err != nil {
				t.Fatal(err)
			}
			write(t, source, stateFile, "keep all bytes")
			trusted := map[string]bool{}
			create := func(path string) error {
				if path == source && failCreation {
					return errors.New("injected creation failure")
				}
				if err := os.Mkdir(path, 0700); err != nil {
					if os.IsExist(err) {
						return windows.ERROR_ALREADY_EXISTS
					}
					return err
				}
				trusted[path] = true
				return nil
			}
			check := func(path string) error {
				if trusted[path] {
					return nil
				}
				return errors.New("untrusted")
			}
			lock, err := recoverJournalDirectoryWith(source, create, check)
			if failCreation {
				if err == nil || !strings.Contains(err.Error(), "injected creation failure") {
					t.Fatalf("expected creation failure: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				lock.Release()
				// A second startup must not quarantine the replacement.
				lock, err = recoverJournalDirectoryWith(source, create, check)
				if err != nil {
					t.Fatal(err)
				}
				lock.Release()
			}
			archives, _ := filepath.Glob(filepath.Join(source+"-recovery", "quarantine-*"))
			if len(archives) != 1 {
				t.Fatalf("archives: %v", archives)
			}
			if readStr(t, filepath.Join(archives[0], stateFile)) != "keep all bytes" {
				t.Fatal("archive changed")
			}
			record := readStr(t, filepath.Join(source+"-recovery", directoryRecoveryRecordName))
			if !strings.Contains(record, filepath.Base(archives[0])) {
				t.Fatalf("archive location lost: %s", record)
			}
			if _, err := os.Lstat(filepath.Join(source, stateFile)); !os.IsNotExist(err) {
				t.Fatalf("untrusted data imported: %v", err)
			}
		})
	}
}
