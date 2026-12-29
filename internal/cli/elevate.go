package cli

import "strings"

// shouldElevateMenu reports whether a menu start should ask for administrator
// rights. A terminal keeps the current read-only menu when rights are missing:
// only a launch from the desktop icon asks. On Windows that launch is the
// process alone on its console, or a parent that is the shell.
func shouldElevateMenu(privileged bool, consoleProcs int, parent string) bool {
	if privileged {
		return false
	}
	if consoleProcs == 1 {
		return true
	}
	switch strings.ToLower(parent) {
	case "explorer.exe", "sihost.exe":
		return true
	}
	return false
}
