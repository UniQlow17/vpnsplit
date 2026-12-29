//go:build darwin

package router

import (
	"os"
	"strings"
)

func stubPort() string { return "53535" }

func stubListenAddr() string { return forwarderIP + ":" + stubPort() }

// stubDNSPointed reports whether our DNS entries still send queries to the stub.
func stubDNSPointed(ids []string) bool {
	for _, id := range ids {
		b, err := os.ReadFile(id)
		if err != nil {
			continue
		}
		s := string(b)
		if strings.Contains(s, "port "+stubPort()) || strings.Contains(s, forwarderIP+"."+stubPort()) {
			return true
		}
	}
	return false
}

func pinLinkDNS(splitConfig) error { return nil }

func unpinLinkDNS() {}
