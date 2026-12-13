package clientcfg

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var (
	// ErrProxyUnavailable indicates that the user's WinINet profile cannot be accessed safely.
	ErrProxyUnavailable = errors.New("per-user Windows system proxy unavailable")
	// ErrProxyChanged means the native proxy settings no longer match the snapshot.
	ErrProxyChanged = errors.New("system proxy settings changed")
)

// MaxProxyBypassUnits bounds the size of a proxy bypass list in UTF-16 code units.
const MaxProxyBypassUnits = 16384

// ManualProxy is a snapshot of the user's LAN settings. ServerID identifies the
// upstream configuration without exposing its address or configuration URL.
type ManualProxy struct {
	SID, ServerID, Bypass string
	Eligible              bool // enabled loopback HTTP proxy without PAC or automatic discovery
}

// loopbackHTTPProxy accepts the Windows single-server form and explicit
// HTTP/HTTPS entries. The HTTPS entry still uses an HTTP CONNECT proxy.
func loopbackHTTPProxy(server string) bool {
	endpointOK := func(endpoint string) bool {
		endpoint = strings.TrimSpace(endpoint)
		if len(endpoint) >= 7 && strings.EqualFold(endpoint[:7], "http://") {
			endpoint = endpoint[7:]
		}
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			return false
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
		if strings.EqualFold(host, "localhost") {
			return true
		}
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Zone() == "" && addr.Unmap().IsLoopback()
	}
	if !strings.ContainsAny(server, "=;") {
		return endpointOK(server)
	}
	var http, https bool
	for _, entry := range strings.Split(server, ";") {
		protocol, endpoint, ok := strings.Cut(entry, "=")
		if !ok || !endpointOK(endpoint) {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(protocol)) {
		case "http":
			if http {
				return false
			}
			http = true
		case "https":
			if https {
				return false
			}
			https = true
		default:
			return false
		}
	}
	return http && https
}
