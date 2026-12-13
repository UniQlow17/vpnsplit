//go:build windows

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLockFileCannotBeReplacedWhileHeld(t *testing.T) {
	dir := t.TempDir()
	lock, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	path := filepath.Join(dir, lockFile)
	if err := os.Remove(path); err == nil {
		t.Fatal("held lock file was deleted")
	}
	if err := os.Rename(path, path+".old"); err == nil {
		t.Fatal("held lock file was renamed")
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("released lock cannot be deleted: %v", err)
	}
}
