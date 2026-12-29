//go:build linux

package router

import (
	"fmt"
	"sync"

	"github.com/UniQlow17/vpnsplit/internal/config"
)

func stubPort() string { return "53" }

func stubListenAddr() string { return forwarderIP + ":" + stubPort() }

var (
	linuxStubMu   sync.Mutex
	linuxStubPrev = map[string][]string{}
)

func stubDNSPointed(ids []string) bool {
	seen := map[string]bool{}
	check := func(link string) bool {
		if link == "" || seen[link] {
			return false
		}
		seen[link] = true
		cur, err := resolvectlGet("dns", link)
		if err != nil {
			return false
		}
		for _, s := range cur {
			if s == forwarderIP {
				return true
			}
		}
		return false
	}
	for _, id := range ids {
		r, ok := config.ParseLinuxResolver(id)
		if ok && check(r.Link) {
			return true
		}
	}
	linuxStubMu.Lock()
	defer linuxStubMu.Unlock()
	for link := range linuxStubPrev {
		if check(link) {
			return true
		}
	}
	return false
}

func pinLinkDNS(cfg splitConfig) error {
	linuxStubMu.Lock()
	defer linuxStubMu.Unlock()
	for _, link := range []string{cfg.corpRoute.Iface, cfg.directRoute.Iface} {
		if link == "" {
			continue
		}
		if _, had := linuxStubPrev[link]; !had {
			cur, err := resolvectlGet("dns", link)
			if err != nil {
				return fmt.Errorf("dns stub: read %s: %w", link, err)
			}
			linuxStubPrev[link] = append([]string(nil), cur...)
		}
		if err := resolvectl("dns", link, forwarderIP); err != nil {
			return fmt.Errorf("dns stub: %s: %w", link, err)
		}
	}
	return nil
}

func unpinLinkDNS() {
	linuxStubMu.Lock()
	defer linuxStubMu.Unlock()
	for link, prev := range linuxStubPrev {
		if len(prev) == 0 {
			_ = resolvectl("dns", link, "")
			continue
		}
		_ = resolvectl(append([]string{"dns", link}, prev...)...)
	}
	linuxStubPrev = map[string][]string{}
}
