//go:build darwin

package router

import (
	"net/netip"
	"testing"

	"github.com/UniQlow17/vpnsplit/internal/config"
)

func TestParseDarwinNetstatMatchesJournalKeys(t *testing.T) {
	out := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                utun6              USc                 utun6
128.0/1            utun6              USc                 utun6
default            192.168.1.1        UGScIg              en0
10.6/16            10.0.97.51         UGSc                utun5
10.226.0.5/32      utun5              USc                 utun5
77.88.44.242/32    192.168.1.1        UGS2c               en0
185.154.124/24     192.168.1.1        UGSc                en0
217.12.106         192.168.1.1        UGSc                en0
`
	tbl := newTable(parseDarwinNetstat(out))
	want := []config.Route{
		{Dest: "0.0.0.0/1", Iface: "utun6", Via: ViaHome, Metric: ownMetric},
		{Dest: "128.0.0.0/1", Iface: "utun6", Via: ViaHome, Metric: ownMetric},
		{Dest: "10.226.0.5/32", Iface: "utun5", Via: ViaCorp, Metric: ownMetric},
		{Dest: "77.88.44.242/32", Iface: "en0", Gateway: "192.168.1.1", Via: ViaDirect, Metric: ownMetric},
		{Dest: "185.154.124.0/24", Iface: "en0", Gateway: "192.168.1.1", Via: ViaDirect, Metric: ownMetric},
		{Dest: "217.12.106.0/24", Iface: "en0", Gateway: "192.168.1.1", Via: ViaDirect, Metric: ownMetric},
		{Dest: "10.6.0.0/16", Iface: "utun5", Gateway: "10.0.97.51", Via: ViaCorp, Metric: ownMetric},
	}
	for _, r := range want {
		if !tbl.has(r) {
			t.Errorf("missing %s via %s gw %s", r.Dest, r.Iface, r.Gateway)
		}
	}
}

func TestLiveDarwinListRoutes(t *testing.T) {
	rs, err := listRoutes()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		t.Fatal("empty table")
	}
	tbl := newTable(rs)
	half := config.Route{Dest: "0.0.0.0/1", Iface: "utun6", Metric: ownMetric}
	if !tbl.has(half) {
		t.Skip("home /1 is not in the table")
	}
	for _, r := range []config.Route{
		half,
		{Dest: "128.0.0.0/1", Iface: "utun6", Metric: ownMetric},
		{Dest: "10.226.0.5/32", Iface: "utun5", Metric: ownMetric},
	} {
		if !tbl.has(r) {
			t.Errorf("live table missing %s %s", r.Dest, r.Iface)
		}
	}
}

func TestParseDarwinDest(t *testing.T) {
	cases := map[string]string{
		"default":       "0.0.0.0/0",
		"0/1":           "0.0.0.0/1",
		"128.0/1":       "128.0.0.0/1",
		"10.6/16":       "10.6.0.0/16",
		"10.1.15/24":    "10.1.15.0/24",
		"10.226.0.5":    "10.226.0.5/32",
		"10.226.0.5/32": "10.226.0.5/32",
		"217.12.106":    "217.12.106.0/24",
	}
	for in, want := range cases {
		got, ok := parseDarwinDest(in)
		if !ok || got != netip.MustParsePrefix(want) {
			t.Errorf("%s: got %v %v, want %s", in, got, ok, want)
		}
	}
}
