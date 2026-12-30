//go:build windows

package clientcfg

import "testing"

func TestManualProxySnapshotIgnoresInactivePAC(t *testing.T) {
	const server = "127.0.0.1:8080"
	const previousPAC = "https://example.test/proxy.pac"
	const flags = proxyTypeDirect | proxyTypeProxy

	manual := manualProxySnapshot(flags, server, "", previousPAC)
	if !manual.Eligible || manual != manualProxySnapshot(flags, server, "", "") {
		t.Fatal("a stored PAC URL with PAC disabled must not affect a manual proxy")
	}
	if active := manualProxySnapshot(flags|proxyTypeAutoconfig, server, "", previousPAC); active.Eligible || active.ServerID == manual.ServerID {
		t.Fatal("an active PAC must invalidate a manual proxy snapshot")
	}
}
