//go:build linux

package desktop

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const desktopMark = "X-VPNSplit-Managed=true"

func dataHome() (string, error) {
	if _, _, sudo := realUser(); !sudo {
		if d := os.Getenv("XDG_DATA_HOME"); d != "" {
			if !filepath.IsAbs(d) {
				return "", fmt.Errorf("XDG_DATA_HOME is not an absolute path")
			}
			return d, nil
		}
	}
	home, err := userHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share"), nil
}

func linuxPaths() (desktopPath, iconPath, markPath string, err error) {
	data, err := dataHome()
	if err != nil {
		return "", "", "", err
	}
	desktopPath = filepath.Join(data, "applications", "vpnsplit.desktop")
	iconPath = filepath.Join(data, "icons", "hicolor", "512x512", "apps", "vpnsplit.png")
	markPath = iconPath + ".vpnsplit-managed"
	return desktopPath, iconPath, markPath, nil
}

func installLinux(exe string, out io.Writer) error {
	desktopPath, iconPath, markPath, err := linuxPaths()
	if err != nil {
		return err
	}
	if err := refuseForeignDesktop(desktopPath); err != nil {
		return err
	}
	if err := refuseForeignIcon(iconPath, markPath); err != nil {
		return err
	}
	body := desktopFile(exe)
	if err := writeFile(desktopPath, []byte(body), 0o644); err != nil {
		return err
	}
	if err := writeFile(iconPath, logoPNG, 0o644); err != nil {
		return err
	}
	if err := writeFile(markPath, []byte(managedMark+"\n"), 0o644); err != nil {
		return err
	}
	refreshLinux(filepath.Dir(desktopPath), iconRoot(iconPath))
	fmt.Fprintf(out, "installed %s\ninstalled %s\n", desktopPath, iconPath)
	return nil
}

func removeLinux(out io.Writer) error {
	desktopPath, iconPath, markPath, err := linuxPaths()
	if err != nil {
		return err
	}
	removed := false
	if ok, err := ourDesktop(desktopPath); err != nil {
		return err
	} else if ok {
		if err := os.Remove(desktopPath); err != nil {
			return err
		}
		fmt.Fprintf(out, "removed %s\n", desktopPath)
		removed = true
	}
	if ok, err := ourIcon(iconPath, markPath); err != nil {
		return err
	} else if ok {
		if err := os.Remove(iconPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Remove(markPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		fmt.Fprintf(out, "removed %s\n", iconPath)
		removed = true
	}
	if !removed {
		fmt.Fprintln(out, "not installed")
		return nil
	}
	refreshLinux(filepath.Dir(desktopPath), iconRoot(iconPath))
	return nil
}

func desktopFile(exe string) string {
	return "[Desktop Entry]\n" +
		"Type=Application\n" +
		"Name=vpnsplit\n" +
		"Comment=Corp traffic through the corp VPN, chosen sites past every VPN, the rest through the home VPN\n" +
		"Exec=sudo " + desktopExec(exe) + "\n" +
		"Icon=vpnsplit\n" +
		"Terminal=true\n" +
		"Categories=Network;\n" +
		"StartupNotify=false\n" +
		desktopMark + "\n"
}

func desktopExec(path string) string {
	if strings.ContainsAny(path, " \t\n\"'\\><~|&;$*?#()`") {
		path = strings.ReplaceAll(path, `\`, `\\`)
		path = strings.ReplaceAll(path, `"`, `\"`)
		return `"` + path + `"`
	}
	return path
}

func refuseForeignDesktop(path string) error {
	ok, err := exists(path)
	if err != nil || !ok {
		return err
	}
	ours, err := ourDesktop(path)
	if err != nil {
		return err
	}
	if !ours {
		return fmt.Errorf("%s is not a vpnsplit desktop file, refusing to replace it", path)
	}
	return nil
}

func refuseForeignIcon(iconPath, markPath string) error {
	ok, err := exists(iconPath)
	if err != nil || !ok {
		return err
	}
	ours, err := ourIcon(iconPath, markPath)
	if err != nil {
		return err
	}
	if !ours {
		return fmt.Errorf("%s is not a vpnsplit icon, refusing to replace it", iconPath)
	}
	return nil
}

func ourDesktop(path string) (bool, error) {
	ok, err := exists(path)
	if err != nil || !ok {
		return false, err
	}
	b, err := readRegular(path, 16<<10)
	if err != nil {
		return false, err
	}
	return strings.Contains(string(b), desktopMark), nil
}

func ourIcon(iconPath, markPath string) (bool, error) {
	ok, err := exists(iconPath)
	if err != nil || !ok {
		return false, err
	}
	b, err := readRegular(markPath, 128)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(string(b)) == managedMark, nil
}

func iconRoot(iconPath string) string {
	// .../icons/hicolor/512x512/apps/vpnsplit.png -> .../icons/hicolor
	return filepath.Dir(filepath.Dir(filepath.Dir(iconPath)))
}

func refreshLinux(apps, icons string) {
	if p, err := exec.LookPath("update-desktop-database"); err == nil {
		_ = exec.Command(p, apps).Run()
	}
	if p, err := exec.LookPath("gtk-update-icon-cache"); err == nil {
		_ = exec.Command(p, "-f", "-t", icons).Run()
	}
}

func installDarwin(string, string, io.Writer) error {
	return fmt.Errorf("install-desktop for macOS is not supported here")
}

func removeDarwin(io.Writer) error {
	return fmt.Errorf("install-desktop for macOS is not supported here")
}
