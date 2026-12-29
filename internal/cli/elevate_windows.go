//go:build windows

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/UniQlow17/vpnsplit/internal/router"
)

// relaunchMenuElevated asks Windows for administrator rights when the menu was
// started from the icon. It returns true when an elevated copy was started and
// this process should exit. A cancelled prompt leaves the read-only menu.
func relaunchMenuElevated(args []string) (bool, error) {
	if !shouldElevateMenu(router.IsPrivileged(), consoleProcessCount(), parentProcessName()) {
		return false, nil
	}
	if err := shellRunAs(args); err != nil {
		fmt.Fprintf(os.Stderr, "administrator rights were not granted: %v\n", err)
		return false, nil
	}
	return true, nil
}

func shellRunAs(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return err
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	params, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return err
	}
	cwd, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, params, cwd, windows.SW_SHOWNORMAL)
}

func consoleProcessCount() int {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	proc := kernel32.NewProc("GetConsoleProcessList")
	var pids [8]uint32
	n, _, _ := proc.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return int(n)
}

func parentProcessName() string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return ""
	}
	self := uint32(os.Getpid())
	parent := uint32(0)
	for {
		if pe.ProcessID == self {
			parent = pe.ParentProcessID
			break
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			return ""
		}
	}
	if parent == 0 {
		return ""
	}
	if err := windows.Process32First(snap, &pe); err != nil {
		return ""
	}
	for {
		if pe.ProcessID == parent {
			return strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			return ""
		}
	}
}
