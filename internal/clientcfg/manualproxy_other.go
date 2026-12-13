//go:build !windows

package clientcfg

// ReadManualProxy reads a snapshot of the current user's LAN proxy settings.
func ReadManualProxy() (ManualProxy, error) { return ManualProxy{}, ErrProxyUnavailable }

// WriteProxyBypass updates only the bypass list if the snapshot is current.
func WriteProxyBypass(ManualProxy, string) error { return ErrProxyUnavailable }
