//go:build windows

package netif

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsAdapterDescriptionIdentifiesCheckPoint(t *testing.T) {
	name, err := windows.UTF16PtrFromString("Ethernet 3")
	if err != nil {
		t.Fatal(err)
	}
	desc, err := windows.UTF16PtrFromString("Check Point Virtual Network Adapter For Endpoint VPN Client")
	if err != nil {
		t.Fatal(err)
	}
	adapters := copyWindowsAdapters(&windows.IpAdapterAddresses{IfIndex: 24, FriendlyName: name, Description: desc})
	a := adapters[0]
	if a.Name != "Ethernet 3" || a.Index != 24 || Classify(a.Name+" "+a.Description) != KindCorp {
		t.Fatalf("native metadata did not identify corporate adapter: %+v", a)
	}
}

func TestActiveAdapterLeaseMatchesCurrentIPv4(t *testing.T) {
	now := time.Unix(30, 0)
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.24")}
	for _, tc := range []struct {
		address string
		expires uint64
		want    bool
	}{
		{address: "192.0.2.24", expires: 35, want: true},
		{address: "192.0.2.23", expires: 35},
		{address: "192.0.2.24", expires: 30},
		{address: "not an address", expires: 35},
		{address: "::1", expires: 35},
	} {
		if got := activeAdapterLease(addrs, tc.address, tc.expires, now); got != tc.want {
			t.Errorf("lease %q expires at %d, active=%v, want %v", tc.address, tc.expires, got, tc.want)
		}
	}
}

func TestParseAdapterDNSKeepsValidIPv4ServersInOrder(t *testing.T) {
	got := parseAdapterDNS("bad 192.0.2.2,192.0.2.1 ::1 224.0.0.1 127.0.0.1 192.0.2.2")
	if want := []string{"192.0.2.2", "192.0.2.1"}; !slices.Equal(got, want) {
		t.Errorf("DNS servers %v, want %v", got, want)
	}
}
