//go:build !linux && !darwin

package desktop

import (
	"fmt"
	"io"
)

func installLinux(string, io.Writer) error {
	return fmt.Errorf("install-desktop is not supported here")
}

func removeLinux(io.Writer) error {
	return fmt.Errorf("install-desktop is not supported here")
}

func installDarwin(string, string, io.Writer) error {
	return fmt.Errorf("install-desktop is not supported here")
}

func removeDarwin(io.Writer) error {
	return fmt.Errorf("install-desktop is not supported here")
}
