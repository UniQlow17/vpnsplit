//go:build linux

package desktop

import "github.com/UniQlow17/vpnsplit/internal/config"

func realUser() (string, int, bool) {
	return config.RealUser()
}
