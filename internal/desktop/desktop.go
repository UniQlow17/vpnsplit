// Package desktop puts the program logo where the desktop of the user shows
// application icons: a .app bundle on macOS and a .desktop file with an icon
// on Linux. Windows already carries the icon inside vpnsplit.exe.
//
// The files belong to the user, not to the system. A file that vpnsplit did
// not write is left alone.
package desktop

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/UniQlow17/vpnsplit/internal/config"
)

// Install writes the desktop icon of the current user.
func Install(version string, out io.Writer) error {
	return install(version, out, runtime.GOOS)
}

// Remove deletes the desktop icon that Install wrote.
func Remove(out io.Writer) error {
	return remove(out, runtime.GOOS)
}

func install(version string, out io.Writer, goos string) error {
	exe, err := currentExe()
	if err != nil {
		return err
	}
	switch goos {
	case "linux":
		return installLinux(exe, out)
	case "darwin":
		return installDarwin(exe, version, out)
	case "windows":
		fmt.Fprintln(out, "the logo is already in vpnsplit.exe")
		return nil
	default:
		return fmt.Errorf("install-desktop is not supported on %s", goos)
	}
}

func remove(out io.Writer, goos string) error {
	switch goos {
	case "linux":
		return removeLinux(out)
	case "darwin":
		return removeDarwin(out)
	case "windows":
		fmt.Fprintln(out, "nothing to remove: the logo is part of vpnsplit.exe")
		return nil
	default:
		return fmt.Errorf("install-desktop is not supported on %s", goos)
	}
}

func currentExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(exe) {
		return "", fmt.Errorf("executable path is not absolute: %s", exe)
	}
	return exe, nil
}

func userHome() (string, error) {
	home, ok := config.RealUserHome()
	if !ok || home == "" {
		return "", fmt.Errorf("cannot tell the home directory of the user")
	}
	return home, nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

func plist(version string) []byte {
	if version == "" {
		version = "dev"
	}
	return []byte(strings.ReplaceAll(string(infoPlist), "@VERSION@", xmlEscape(version)))
}
