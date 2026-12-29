//go:build windows

package router

import "strings"

func stubPort() string { return "53" }

func stubListenAddr() string { return forwarderIP + ":" + stubPort() }

func stubDNSPointed(ids []string) bool {
	list, err := osBackend{}.ListResolvers()
	if err != nil {
		return false
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[strings.ToLower(id)] = true
	}
	for _, r := range list {
		if !r.Ours {
			continue
		}
		if len(want) > 0 && !want[strings.ToLower(r.ID)] {
			continue
		}
		if strings.Contains(r.Detail, forwarderIP) {
			return true
		}
	}
	return false
}

func pinLinkDNS(splitConfig) error { return nil }

func unpinLinkDNS() {}
