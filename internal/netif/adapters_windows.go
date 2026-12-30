//go:build windows

package netif

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// WindowsAdapter holds a snapshot of the IP Helper data for one adapter.
type WindowsAdapter struct {
	Name, Description string
	Index, IPv4Metric int
	DNSServers, Zones []string

	id            string
	up            bool
	preferredIPv4 []netip.Addr
	leasedIPv4    []netip.Addr
}

// WindowsAdapters reads adapter metadata in one bounded IP Helper query.
func WindowsAdapters() ([]WindowsAdapter, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	const maxSize = 4 << 20
	size := uint32(15000)
	for range 3 {
		if size < uint32(unsafe.Sizeof(windows.IpAdapterAddresses{})) || size > maxSize {
			return nil, fmt.Errorf("invalid IP Helper adapter buffer size %d", size)
		}
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, head, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read Windows adapters: %w", err)
		}
		adapters := copyWindowsAdapters(head)
		runtime.KeepAlive(buf)
		return adapters, nil
	}
	return nil, fmt.Errorf("read Windows adapters: %w", windows.ERROR_BUFFER_OVERFLOW)
}

func copyWindowsAdapters(head *windows.IpAdapterAddresses) []WindowsAdapter {
	var adapters []WindowsAdapter
	for a := head; a != nil; a = a.Next {
		info := WindowsAdapter{
			Name:        windows.UTF16PtrToString(a.FriendlyName),
			Description: windows.UTF16PtrToString(a.Description),
			Index:       int(a.IfIndex),
			IPv4Metric:  int(a.Ipv4Metric),
			id:          windows.BytePtrToString(a.AdapterName),
			up:          a.OperStatus == windows.IfOperStatusUp,
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip := socketIPv4(d.Address); ip.IsValid() {
				info.DNSServers = append(info.DNSServers, ip.String())
			}
		}
		if zone := windows.UTF16PtrToString(a.DnsSuffix); zone != "" {
			info.Zones = append(info.Zones, zone)
		}
		if a.Length >= uint32(unsafe.Sizeof(*a)) {
			for z := a.FirstDnsSuffix; z != nil; z = z.Next {
				zone := windows.UTF16ToString(z.String[:])
				if zone != "" && !slices.Contains(info.Zones, zone) {
					info.Zones = append(info.Zones, zone)
				}
			}
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip := socketIPv4(u.Address); ip.IsValid() && u.DadState == windows.IpDadStatePreferred {
				info.preferredIPv4 = append(info.preferredIPv4, ip)
				if u.PrefixOrigin == windows.IpPrefixOriginDhcp && u.SuffixOrigin == windows.IpSuffixOriginDhcp {
					info.leasedIPv4 = append(info.leasedIPv4, ip)
				}
			}
		}
		adapters = append(adapters, info)
	}
	return adapters
}

func socketIPv4(a windows.SocketAddress) netip.Addr {
	if a.Sockaddr == nil || a.SockaddrLength <= 0 || a.Sockaddr.Addr.Family != windows.AF_INET {
		return netip.Addr{}
	}
	ip, _ := netip.AddrFromSlice(a.IP())
	return ip
}

// WindowsAdapterByName reads the current adapter settings for name.
func WindowsAdapterByName(name string) (WindowsAdapter, bool) {
	adapters, err := WindowsAdapters()
	if err == nil {
		for _, a := range adapters {
			if a.Name == name {
				return a, true
			}
		}
	}
	return WindowsAdapter{}, false
}

// CheckPointDNS returns adapter DNS settings, including the current Check
// Point IPv4 lease if the driver did not publish its DNS via IP Helper.
func (a WindowsAdapter) CheckPointDNS() (servers, zones []string) {
	if len(a.DNSServers) > 0 || !a.up || len(a.preferredIPv4) == 0 {
		return a.DNSServers, a.Zones
	}
	p, ok := findProvider(a.Description)
	if !ok || p.Name != "Check Point" {
		return nil, a.Zones
	}
	guid, err := windows.GUIDFromString(a.id)
	if err != nil {
		return nil, a.Zones
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`+guid.String(), registry.QUERY_VALUE)
	if err != nil {
		return nil, a.Zones
	}
	defer key.Close()

	static, _, err := key.GetStringValue("NameServer")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return nil, a.Zones
	}
	if strings.TrimSpace(static) != "" {
		return parseAdapterDNS(static), a.Zones
	}
	enabled, _, _ := key.GetIntegerValue("EnableDHCP")
	address, _, _ := key.GetStringValue("DhcpIPAddress")
	expires, _, _ := key.GetIntegerValue("LeaseTerminatesTime")
	if enabled != 1 || !activeAdapterLease(a.leasedIPv4, address, expires, time.Now()) {
		return nil, a.Zones
	}
	leasedDNS, _, _ := key.GetStringValue("DhcpNameServer")
	servers = parseAdapterDNS(leasedDNS)
	zones = a.Zones
	if len(servers) > 0 && len(zones) == 0 {
		if zone, _, err := key.GetStringValue("DhcpDomain"); err == nil && zone != "" {
			zones = []string{zone}
		}
	}
	return servers, zones
}

func activeAdapterLease(addrs []netip.Addr, address string, expires uint64, now time.Time) bool {
	ip, err := netip.ParseAddr(strings.TrimSpace(address))
	return err == nil && ip.Is4() && expires > uint64(now.Unix()) && slices.Contains(addrs, ip)
}

func parseAdapterDNS(text string) []string {
	var servers []string
	for _, s := range strings.Fields(strings.ReplaceAll(text, ",", " ")) {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() && ip.IsGlobalUnicast() && !slices.Contains(servers, ip.String()) {
			servers = append(servers, ip.String())
		}
	}
	return servers
}

// descriptions maps the adapter name to its driver description. The native
// API works without the PowerShell Get-NetAdapter CIM provider.
func descriptions() map[string]string {
	m := map[string]string{}
	if adapters, err := WindowsAdapters(); err == nil {
		for _, a := range adapters {
			m[a.Name] = a.Description
		}
	}
	return m
}
