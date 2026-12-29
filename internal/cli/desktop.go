package cli

import (
	"fmt"
	"io"

	"github.com/UniQlow17/vpnsplit/internal/desktop"
)

// cmdInstallDesktop puts the logo where the desktop shows application icons.
// It needs no admin rights: the files belong to the current user.
func cmdInstallDesktop(args []string, version string, out io.Writer) error {
	remove := false
	for _, a := range args {
		if a != "--remove" || remove {
			return fmt.Errorf("usage: vpnsplit install-desktop [--remove]")
		}
		remove = true
	}
	if remove {
		return desktop.Remove(out)
	}
	return desktop.Install(version, out)
}
