//go:build !windows

package cli

func relaunchMenuElevated([]string) (bool, error) {
	return false, nil
}
