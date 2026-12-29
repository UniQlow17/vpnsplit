package router

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/UniQlow17/vpnsplit/internal/config"
)

func TestLongestZonePrefersCorpOverDirectTLD(t *testing.T) {
	cfg := splitConfig{
		corpZones:   []string{"alfabank.ru", "moscow.alfaintra.net"},
		directZones: []string{"ru", "xn--p1ai"},
	}
	if via, _ := cfg.pick("owa.alfabank.ru"); via != ViaCorp {
		t.Fatalf("owa.alfabank.ru via %q, want corp", via)
	}
	if via, _ := cfg.pick("ya.ru"); via != ViaDirect {
		t.Fatalf("ya.ru via %q, want direct", via)
	}
	if via, _ := cfg.pick("example.com"); via != "" {
		t.Fatalf("example.com via %q, want none", via)
	}
}

func TestDirectAnswerSkipsCorpPrefix(t *testing.T) {
	cfg := splitConfig{
		directRoute: config.Route{Iface: "en0", Gateway: "192.168.1.1", Via: ViaDirect},
		corpNets:    []netip.Prefix{netip.MustParsePrefix("10.212.210.0/24")},
	}
	if _, ok := cfg.routeFor(ViaDirect, netip.MustParseAddr("10.212.210.159")); ok {
		t.Fatal("a corp address must not get a direct /32")
	}
	r, ok := cfg.routeFor(ViaDirect, netip.MustParseAddr("77.88.44.242"))
	if !ok || r.Dest != "77.88.44.242/32" || r.Iface != "en0" || r.Via != ViaDirect {
		t.Fatalf("direct route: %+v %v", r, ok)
	}
}

func TestKeepLearnedDirectSlash32(t *testing.T) {
	m := &Manager{}
	st := &config.State{Routes: []config.Route{
		{Dest: "77.88.44.242/32", Iface: "en0", Gateway: "192.168.1.1", Via: ViaDirect},
		{Dest: "8.8.8.8/32", Iface: "en0", Gateway: "192.168.1.1", Via: ViaDirect},
	}}
	p := &plan{
		direct: &dnsPlan{ids: []string{"/etc/resolver/ru"}},
		routes: []config.Route{{Dest: "8.8.8.8/32", Iface: "en0", Gateway: "192.168.1.1", Via: ViaDirect}},
	}
	m.keepLearned(st, p)
	if len(p.routes) != 2 {
		t.Fatalf("kept %d routes, want 2: %+v", len(p.routes), p.routes)
	}
}

func TestWithForwarderSigChangesTarget(t *testing.T) {
	sig := "en0|192.168.1.1|/etc/resolver/ru"
	got := withForwarderSig(sig)
	if dnsTarget(got) == dnsTarget(sig) {
		t.Fatalf("forwarder sig %q still targets %q", got, dnsTarget(sig))
	}
}

func TestSplitStubMissingIgnoresForeignFiles(t *testing.T) {
	if splitStubMissing([]string{"/etc/resolver/does-not-exist-vpnsplit"}) {
		t.Fatal("missing foreign file must not look like a dead stub")
	}
}

func TestDNSCacheRewritesID(t *testing.T) {
	f := &splitForwarder{}
	req := []byte{0x12, 0x34, 0x01, 0x00}
	resp := []byte{0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	f.storeCache("ya.ru", 1, resp)
	got := f.cached("ya.ru", 1, req)
	if len(got) < 2 || got[0] != 0x12 || got[1] != 0x34 {
		t.Fatalf("cached id %v", got)
	}
}

func TestDNSAAnswersReadsCompressedResponse(t *testing.T) {
	// query id, flags, one question ya.ru A, one answer A 77.88.44.242 with pointer
	msg := []byte{
		0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x02, 'y', 'a', 0x02, 'r', 'u', 0x00, 0x00, 0x01, 0x00, 0x01,
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
		77, 88, 44, 242,
	}
	got := dnsAAnswers(msg)
	if len(got) != 1 || got[0] != netip.MustParseAddr("77.88.44.242") {
		t.Fatalf("answers %v", got)
	}
}

func TestDNSNoDataKeepsNXDOMAIN(t *testing.T) {
	req := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 'y', 'a', 0x02, 'r', 'u', 0x00, 0x00, 0x1c, 0x00, 0x01,
	}
	nx := []byte{0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if got := dnsNoData(req, nx); got[3]&0x0f != 3 {
		t.Fatalf("NXDOMAIN rewritten: %v", got)
	}
	ok := []byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	got := dnsNoData(req, ok)
	if len(got) != len(req) || got[6] != 0 || got[7] != 0 {
		t.Fatalf("AAAA answer kept: %v", got)
	}
}

func TestDNSNameRejectsPointerLoop(t *testing.T) {
	msg := []byte{
		0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x0c,
	}
	if _, _, err := dnsQuestion(msg); err == nil {
		t.Fatal("a pointer to itself must be rejected")
	}
}

func TestDNSCacheExpiryFreesSlot(t *testing.T) {
	f := &splitForwarder{}
	f.cache.Store(cacheKey("ya.ru", 1), dnsCacheEntry{
		resp:  []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11},
		until: time.Now().Add(-time.Second),
	})
	f.ncache.Store(dnsCacheMax)
	if got := f.cached("ya.ru", 1, []byte{1, 2}); got != nil {
		t.Fatal("expired entry must miss")
	}
	if f.ncache.Load() != dnsCacheMax-1 {
		t.Fatalf("ncache %d, want %d", f.ncache.Load(), dnsCacheMax-1)
	}
	f.storeCache("example.com", 1, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	if f.ncache.Load() != dnsCacheMax {
		t.Fatalf("ncache after store %d, want %d", f.ncache.Load(), dnsCacheMax)
	}
}

func TestReleaseForwarderRestoresDarwinDNS(t *testing.T) {
	corp := testResolver("alfabank.ru")
	direct := testResolver("ru")
	r := newRig(&config.State{
		Resolvers: []string{corp, direct},
		DNSSig:    "corp+fwd;direct+fwd",
	})
	r.m.goos = "darwin"
	r.m.fwdCfg = splitConfig{
		corpZones:   []string{"alfabank.ru"},
		directZones: []string{"ru"},
		corpDNS:     []string{"10.226.0.5"},
		directDNS:   []string{"192.168.1.1"},
	}
	r.m.releaseForwarder()
	got := strings.Join(r.b.calls(), "\n")
	if !strings.Contains(got, "adddns "+corp+" 10.226.0.5") {
		t.Fatalf("corp resolver not restored:\n%s", got)
	}
	if !strings.Contains(got, "adddns "+direct+" 192.168.1.1") {
		t.Fatalf("direct resolver not restored:\n%s", got)
	}
	st, _, _ := r.store.Load()
	if strings.Contains(st.DNSSig, "+fwd") {
		t.Fatalf("DNSSig still points at the stub: %q", st.DNSSig)
	}
}

func TestKeepLearnedUsesLivePins(t *testing.T) {
	m := &Manager{}
	m.learned = []config.Route{{Dest: "77.88.44.242/32", Iface: "en0", Gateway: "192.168.1.1", Via: ViaDirect}}
	st := &config.State{}
	p := &plan{direct: &dnsPlan{ids: []string{"/etc/resolver/ru"}}}
	m.keepLearned(st, p)
	if len(p.routes) != 1 || p.routes[0].Dest != "77.88.44.242/32" {
		t.Fatalf("live pin lost: %+v", p.routes)
	}
}
