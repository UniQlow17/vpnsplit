package desktop

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLauncherAsksForAdmin(t *testing.T) {
	if !strings.Contains(string(launcherSH), "exec sudo ") {
		t.Fatal("the macOS launcher must start the menu with sudo")
	}
}

func TestPlistEscapesVersion(t *testing.T) {
	got := string(plist(`1.0<beta>&`))
	if strings.Contains(got, "@VERSION@") {
		t.Fatal("version placeholder left in the plist")
	}
	if !strings.Contains(got, "1.0&lt;beta&gt;&amp;") {
		t.Fatalf("version was not escaped:\n%s", got)
	}
}

func TestInstallAndRemove(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("desktop icons are installed on macOS and Linux")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	t.Setenv("SUDO_USER", "")
	t.Setenv("PKEXEC_UID", "")

	var out bytes.Buffer
	if err := Install("1.2.3", &out); err != nil {
		t.Fatal(err)
	}
	if err := Install("1.2.3", &out); err != nil {
		t.Fatalf("second install: %v", err)
	}
	assertInstalled(t, home)

	out.Reset()
	if err := Remove(&out); err != nil {
		t.Fatal(err)
	}
	assertRemoved(t, home)
}

func TestRefusesForeignFile(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("desktop icons are installed on macOS and Linux")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	t.Setenv("SUDO_USER", "")
	t.Setenv("PKEXEC_UID", "")
	plantForeign(t, home)
	if err := Install("dev", &bytes.Buffer{}); err == nil {
		t.Fatal("a foreign file must be left alone")
	}
}

func assertInstalled(t *testing.T, home string) {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		app := filepath.Join(home, "Applications", "vpnsplit.app")
		for _, p := range []string{
			filepath.Join(app, "Contents", "Info.plist"),
			filepath.Join(app, "Contents", "MacOS", "vpnsplit"),
			filepath.Join(app, "Contents", "MacOS", "vpnsplit-bin"),
			filepath.Join(app, "Contents", "Resources", "logo.icns"),
			filepath.Join(app, "Contents", "Resources", "vpnsplit.managed"),
		} {
			if _, err := os.Stat(p); err != nil {
				t.Errorf("%s: %v", p, err)
			}
		}
		plist, err := os.ReadFile(filepath.Join(app, "Contents", "Info.plist"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(plist), "<string>1.2.3</string>") {
			t.Errorf("plist has no version:\n%s", plist)
		}
		if !strings.Contains(string(plist), "logo") {
			t.Error("plist does not name the icon")
		}
	case "linux":
		desktop := filepath.Join(home, ".local", "share", "applications", "vpnsplit.desktop")
		icon := filepath.Join(home, ".local", "share", "icons", "hicolor", "512x512", "apps", "vpnsplit.png")
		b, err := os.ReadFile(desktop)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "Icon=vpnsplit") || !strings.Contains(string(b), "X-VPNSplit-Managed=true") {
			t.Errorf("desktop file:\n%s", b)
		}
		if !strings.Contains(string(b), "Exec=sudo ") {
			t.Errorf("desktop launch must ask for sudo:\n%s", b)
		}
		got, err := os.ReadFile(icon)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(logoPNG) {
			t.Errorf("icon size %d, want %d", len(got), len(logoPNG))
		}
	}
}

func assertRemoved(t *testing.T, home string) {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		app := filepath.Join(home, "Applications", "vpnsplit.app")
		if _, err := os.Stat(app); !os.IsNotExist(err) {
			t.Errorf("app still there: %v", err)
		}
	case "linux":
		desktop := filepath.Join(home, ".local", "share", "applications", "vpnsplit.desktop")
		icon := filepath.Join(home, ".local", "share", "icons", "hicolor", "512x512", "apps", "vpnsplit.png")
		if _, err := os.Stat(desktop); !os.IsNotExist(err) {
			t.Errorf("desktop file still there: %v", err)
		}
		if _, err := os.Stat(icon); !os.IsNotExist(err) {
			t.Errorf("icon still there: %v", err)
		}
	}
}

func plantForeign(t *testing.T, home string) {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		app := filepath.Join(home, "Applications", "vpnsplit.app")
		if err := os.MkdirAll(app, 0o755); err != nil {
			t.Fatal(err)
		}
	case "linux":
		dir := filepath.Join(home, ".local", "share", "applications")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "vpnsplit.desktop"), []byte("[Desktop Entry]\nName=other\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
