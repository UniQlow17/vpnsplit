//go:build darwin

package desktop

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func appPath() (string, error) {
	home, err := userHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Applications", "vpnsplit.app"), nil
}

func installDarwin(exe, version string, out io.Writer) error {
	app, err := appPath()
	if err != nil {
		return err
	}
	if err := refuseForeignApp(app); err != nil {
		return err
	}
	bin, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	if len(bin) == 0 {
		return fmt.Errorf("%s is empty", exe)
	}
	if err := writeApp(app, bin, version); err != nil {
		return err
	}
	fmt.Fprintf(out, "installed %s\n", app)
	return nil
}

func removeDarwin(out io.Writer) error {
	app, err := appPath()
	if err != nil {
		return err
	}
	ok, err := ourApp(app)
	if err != nil {
		return err
	}
	if !ok {
		if existsApp, err := exists(app); err != nil {
			return err
		} else if existsApp {
			return fmt.Errorf("%s is not a vpnsplit application, refusing to remove it", app)
		}
		fmt.Fprintln(out, "not installed")
		return nil
	}
	if err := os.RemoveAll(app); err != nil {
		return err
	}
	fmt.Fprintf(out, "removed %s\n", app)
	return nil
}

func writeApp(app string, bin []byte, version string) error {
	macOS := filepath.Join(app, "Contents", "MacOS")
	res := filepath.Join(app, "Contents", "Resources")
	if err := ensureDir(macOS); err != nil {
		return err
	}
	if err := ensureDir(res); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(app, "Contents", "Info.plist"), plist(version), 0o644); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(macOS, "vpnsplit"), launcherSH, 0o755); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(macOS, "vpnsplit-bin"), bin, 0o755); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(res, "logo.icns"), logoICNS, 0o644); err != nil {
		return err
	}
	return writeFile(filepath.Join(res, "vpnsplit.managed"), []byte(managedMark+"\n"), 0o644)
}

func refuseForeignApp(app string) error {
	ok, err := exists(app)
	if err != nil || !ok {
		return err
	}
	ours, err := ourApp(app)
	if err != nil {
		return err
	}
	if !ours {
		return fmt.Errorf("%s is not a vpnsplit application, refusing to replace it", app)
	}
	return nil
}

func ourApp(app string) (bool, error) {
	fi, err := os.Lstat(app)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return false, fmt.Errorf("%s is not a plain directory", app)
	}
	b, err := readRegular(filepath.Join(app, "Contents", "Resources", "vpnsplit.managed"), 128)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return string(b) == managedMark+"\n" || string(b) == managedMark, nil
}

func installLinux(string, io.Writer) error {
	return fmt.Errorf("install-desktop for Linux is not supported here")
}

func removeLinux(io.Writer) error {
	return fmt.Errorf("install-desktop for Linux is not supported here")
}
