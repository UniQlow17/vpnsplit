// Package router adds and removes OS routes and keeps a journal of them.
//
// Only routes recorded in the journal are ever removed; the system default
// route and the VPN clients' own routes are never modified.
package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/UniQlow17/vpnsplit/internal/clientcfg"
	"github.com/UniQlow17/vpnsplit/internal/config"
	"github.com/UniQlow17/vpnsplit/internal/netif"
	"github.com/UniQlow17/vpnsplit/internal/ripe"
)

// Where a route sends traffic.
const (
	ViaCorp   = "corp"
	ViaHome   = "home"
	ViaDirect = "direct"
)

// errExists is returned by addRoute when the route is already in the table
// (a VPN client or the OS set it up). It is detected without reading
// localized command output where the OS allows it.
var errExists = errors.New("route already exists")

// errNotOurs is returned by DelRoute for a route that is in the table but does
// not look like the one the journal describes (somebody else's route to the
// same place). It stays; the entry is dropped from the journal and the report
// says so (Report.Left). Callers that only want the route gone ignore it.
var errNotOurs = errors.New("not ours")

// ignoreNotOurs: for callers that only want the route gone, a route that is not
// ours is not theirs to remove, and that is all right.
func ignoreNotOurs(err error) error {
	if errors.Is(err, errNotOurs) {
		return nil
	}
	return err
}

// errResolverExists is returned by addResolver when a DNS entry for the zone
// is already there and is not ours: it stays as it is, which is no failure.
var errResolverExists = errors.New("DNS entry already exists")

// ifaceByName finds an adapter by its exact name in the list of the OS. found
// is false only if the list was read and has no such adapter; an error means
// the list could not be read, which says nothing about the adapter.
func ifaceByName(name string) (index int, found bool, err error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return 0, false, fmt.Errorf("list of adapters: %w", err)
	}
	for _, i := range ifs {
		if i.Name == name {
			return i.Index, true, nil
		}
	}
	return 0, false, nil
}

// Gateway is the physical uplink (Wi-Fi, Ethernet) used by direct routes.
type Gateway struct{ Iface, Router string }

// Env is what is connected right now.
type Env struct {
	Corp, Home     netif.Info
	CorpOK, HomeOK bool
	HomeProxy      bool // a supported local Windows proxy is configured in HOME auto mode
	proxy          clientcfg.ManualProxy
	GW             Gateway
	GWOK           bool
	GWv6           bool           // the physical adapter has a global IPv6 address
	GWNets         []netip.Prefix // the IPv4 networks of the physical adapter: a host in one is reached on the link
	V6Cap          V6Cap          // whether the home VPN client takes IPv4 and IPv6 by its own policy rules (see V6Status)
	Ifs            []netif.Info   // all the adapters, as read by Detect (for the diagnostics)
}

// Any reports whether at least one VPN is connected.
func (e Env) Any() bool { return e.CorpOK || e.HomeOK || e.HomeProxy }

// Detect finds the configured VPN adapters and the physical gateway.
func Detect(cfg *config.Config) Env {
	var e Env
	ifs, err := netif.List() // read once: the adapters, the VPNs and the IPv6 of the gateway come from this list
	e.Ifs = ifs
	if err == nil {
		e.Corp, e.CorpOK = netif.ResolveIn(ifs, cfg.Corp, netif.KindCorp, "")
		e.Home, e.HomeOK = netif.ResolveIn(ifs, cfg.Home, netif.KindVPN, e.Corp.Name)
		if !e.HomeOK && netif.IsAuto(cfg.Home) && cfg.Rest == config.RestHome {
			if proxy, err := clientcfg.ReadManualProxy(); err == nil && proxy.Eligible {
				e.HomeProxy, e.proxy = true, proxy
			}
		}
	}
	e.GW, e.GWOK = physicalGateway()
	if e.GWOK {
		if i, ok := netif.FindIn(ifs, e.GW.Iface); ok {
			e.GWv6 = i.HasV6()
			e.GWNets = i.Nets
		}
	}
	if e.HomeOK && e.Home.HasV6() && cfg.Rest == config.RestHome {
		e.V6Cap = v6CapOf(osBackend{}, e.Home.Name) // two reads of the tables, only when IPv6 is in play
	}
	return e
}

// Sig identifies the adapters and rules routes are applied for; when it
// changes (a VPN reconnected on another adapter, another Wi-Fi, new rules)
// the routes must be applied again.
func Sig(cfg *config.Config, e Env) string {
	b, _ := json.Marshal(cfg)
	h := fnv.New32a()
	h.Write(b)
	sig := fmt.Sprintf("corp=%s home=%s gw=%s/%s cfg=%x",
		ident(e.CorpOK, e.Corp), ident(e.HomeOK, e.Home), e.GW.Iface, e.GW.Router, h.Sum32())
	if e.HomeProxy {
		sig += " proxy=" + e.proxy.ServerID
		if e.proxyHasIPv6() {
			sig += " ipv6"
		}
	}
	return sig
}

// Sync decides what keeps routes in line with what is connected: apply when
// something changed since the last apply, reset when no VPN is left.
func Sync(cfg *config.Config, e Env, st *config.State) (apply, reset bool) {
	if !e.Any() {
		return false, !st.Empty()
	}
	return Sig(cfg, e) != st.Sig || (e.HomeProxy && st.ProxyBypass != nil && !e.ProxyApplied(st)), false
}

// Apply brings the routing in line with cfg and what is connected: corp
// rules go through the corp VPN, direct rules past every VPN and, if
// configured, everything else through the home VPN. Whatever is not
// connected is skipped. It does not start from scratch: what is in place
// stays, what is missing is added and what is ours but not wanted any more
// is removed (see reconcile). Progress goes to w. The Manager must own the
// journal (see Acquire).
func (m *Manager) Apply(cfg *config.Config, w io.Writer) error {
	if err := m.requireOwner(); err != nil {
		return err
	}
	if err := m.begin(); err != nil {
		return err
	}
	defer m.unlockSem()
	e := m.detect(cfg)
	if !e.Any() {
		return fmt.Errorf("no VPN is connected: connect the corporate and/or home VPN first")
	}
	return m.applyEnv(cfg, e, w)
}

func (m *Manager) applyEnv(cfg *config.Config, e Env, w io.Writer) error {
	show := func(role, sel string, ok bool, i netif.Info) {
		if ok {
			fmt.Fprintf(w, "%s: %s\n", role, i.Label())
		} else {
			fmt.Fprintf(w, "%s: not connected (%s), its rules are skipped\n", role, sel)
		}
	}
	show("corp VPN", cfg.Corp, e.CorpOK, e.Corp)
	if e.HomeProxy {
		fmt.Fprintln(w, "home VPN: Windows system proxy (proxy-aware apps only)")
	} else {
		show("home VPN", cfg.Home, e.HomeOK, e.Home)
	}
	if e.GWOK {
		fmt.Fprintf(w, "direct:   %s via %s\n", e.GW.Iface, e.GW.Router)
	} else if len(cfg.DirectNetworks)+len(cfg.DirectDomains) > 0 {
		fmt.Fprintln(w, "direct:   no Wi-Fi/Ethernet gateway found, direct rules are skipped")
	}
	st, _, status := m.loadJournal()
	if err := statusErr(status); err != nil {
		return err
	}
	proxyAllowed := e.HomeProxy
	if st.ProxyBypass != nil {
		bypassReverted := st.Sig != pendingSig && e.HomeProxy &&
			e.proxy.SID == st.ProxyBypass.SID && e.proxy.Bypass == st.ProxyBypass.Before
		if err := m.restoreProxyBypass(m.ctx, *st.ProxyBypass); errors.Is(err, errNotOurs) || (err == nil && bypassReverted) {
			fmt.Fprintln(w, "  ! proxy bypass changed externally, leaving the user's settings in place")
			proxyAllowed = false
		} else if err != nil {
			return fmt.Errorf("restore proxy bypass before updating routes: %w", err)
		} else if e.HomeProxy {
			e.proxy.Bypass = st.ProxyBypass.Before
		}
		st.ProxyBypass = nil
		st.Sig = pendingSig
		if err := m.save(st); err != nil {
			return fmt.Errorf("record restored proxy bypass: %w", err)
		}
	}
	if m.clientScan != nil {
		// the last read of the client files, no waiting for a new one; only the
		// clients whose adapter is up count
		setFakeRanges(fakeRangesFor(m.clientScan(), e.Ifs))
	}
	m.memo = newDNSMemo()
	defer probes.scope()()
	defer func() { m.memo = nil }()
	tbl, rs := m.readTables()
	if bp := m.bootstrapPlan(cfg, e, st, tbl, rs); bp != nil {
		m.notePlanned(bp.routes)
		// the corp DNS must be reachable before the corp domains are resolved
		if err := m.reconcile(st, bp, tbl, rs, pendingSig, true, io.Discard); err != nil {
			return err
		}
		if st, _, status = m.loadJournal(); statusErr(status) != nil {
			return statusErr(status)
		}
		tbl, rs = m.readTables()
	}
	p := m.buildPlan(cfg, e, st, tbl, rs, w)
	if !proxyAllowed {
		p.proxy = nil
	}
	m.keepLearned(st, p)
	m.notePlanned(p.routes)
	for _, s := range p.warns {
		fmt.Fprintf(w, "  ! %s\n", s)
	}
	if err := m.prepareForwarder(cfg, e, p); err != nil {
		fmt.Fprintf(w, "  ! %s\n", err)
	}
	return m.reconcile(st, p, tbl, rs, Sig(cfg, e), false, w)
}

// keepLearned puts back the /32 routes the DNS stub pinned for a mask: the
// next apply would otherwise remove them as unwanted.
func (m *Manager) keepLearned(st *config.State, p *plan) {
	have := make(map[string]bool, len(p.routes))
	for _, r := range p.routes {
		have[r.Dest] = true
	}
	routes := append([]config.Route(nil), st.Routes...)
	m.learnMu.Lock()
	routes = append(routes, m.learned...)
	m.learnMu.Unlock()
	for _, r := range routes {
		if have[r.Dest] || !strings.HasSuffix(r.Dest, "/32") {
			continue
		}
		switch {
		case r.Via == ViaDirect && p.direct != nil:
		case r.Via == ViaCorp && p.dns != nil:
		default:
			continue
		}
		p.routes = append(p.routes, r)
		have[r.Dest] = true
	}
}

// prepareForwarder starts the live DNS stub before resolver files are written,
// so a lookup of a direct mask can pin a /32 past every VPN before the answer
// is returned. A one-shot apply cannot keep the stub: its files stay on the
// real servers.
func (m *Manager) prepareForwarder(cfg *config.Config, e Env, p *plan) error {
	if !m.useForwarder() {
		m.stopForwarder()
		return nil
	}
	sc := splitConfig{}
	if p.dns != nil {
		sc.corpZones = zonesOf(p.dns.ids)
		sc.corpDNS = append([]string(nil), p.dns.servers...)
		sc.corpRoute = config.Route{Iface: e.Corp.Name, Gateway: cfg.CorpGateway, Via: ViaCorp}
	}
	if p.direct != nil {
		sc.directZones = zonesOf(p.direct.ids)
		sc.directDNS = m.directServers(e)
		sc.directDNS, _ = newAvoid().filterServers(sc.directDNS)
		sc.directRoute = config.Route{Iface: e.GW.Iface, Gateway: e.GW.Router, Via: ViaDirect}
	}
	for _, r := range p.routes {
		if r.Via == ViaCorp {
			if pf, err := netip.ParsePrefix(r.Dest); err == nil {
				sc.corpNets = append(sc.corpNets, pf.Masked())
			}
		}
	}
	if len(sc.corpZones)+len(sc.directZones) == 0 {
		m.stopForwarder()
		return nil
	}
	m.fwdMu.Lock()
	m.fwdCfg = sc
	m.fwdMu.Unlock()
	return m.startForwarder(sc)
}

func zonesOf(ids []string) []string {
	var out []string
	for _, id := range ids {
		if z := zoneOfResolver(id); config.ValidZone(z) {
			out = append(out, z)
		}
	}
	return out
}

func zoneOfResolver(id string) string {
	if r, ok := config.ParseLinuxResolver(id); ok {
		return r.Zone
	}
	z := id
	if i := strings.LastIndex(id, "/"); i >= 0 {
		z = id[i+1:]
	}
	return z
}

// applyCache remembers what a probe of the OS answered while one apply runs (is
// systemd-resolved there: a tool run each time it is asked) and forgets it at
// the end. Outside of an apply nothing is remembered.
type applyCache struct {
	mu sync.Mutex
	on int
	v  map[string]bool
}

var probes applyCache

// scope starts remembering; the returned function ends it.
func (c *applyCache) scope() func() {
	c.mu.Lock()
	c.on++
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		if c.on--; c.on == 0 {
			c.v = nil
		}
		c.mu.Unlock()
	}
}

// get returns the answer of probe, asked once per scope.
func (c *applyCache) get(key string, probe func() bool) bool {
	c.mu.Lock()
	if v, ok := c.v[key]; ok && c.on > 0 {
		c.mu.Unlock()
		return v
	}
	c.mu.Unlock()
	v := probe()
	c.mu.Lock()
	if c.on > 0 {
		if c.v == nil {
			c.v = map[string]bool{}
		}
		c.v[key] = v
	}
	c.mu.Unlock()
	return v
}

// readTables reads the routing table and the policy rules. What cannot be
// read is marked unknown: the journal is then taken for the truth.
func (m *Manager) readTables() (*table, *ruleSet) {
	tbl, rs := &table{byKey: map[rkey]OSRoute{}}, &ruleSet{}
	if routes, err := m.b.Routes(); err == nil {
		tbl = newTable(routes)
	}
	if rules, err := m.b.Rules(); err == nil {
		rs = newRuleSet(rules)
	}
	return tbl, rs
}

// expandNets replaces autonomous systems ("AS49675") with the networks they
// announce according to RIPE; plain networks pass through.
func expandNets(rules []string, w io.Writer) []string {
	var out []string
	for _, r := range rules {
		if !config.IsAS(r) {
			out = append(out, r)
			continue
		}
		nets, fetched, err := ripe.Prefixes(r)
		if err != nil {
			fmt.Fprintf(w, "  ! %s: %v\n", r, err)
			continue
		}
		note := ""
		if time.Since(fetched) > 24*time.Hour {
			note = fmt.Sprintf(" (RIPE unreachable, list from %s)", fetched.Format("2006-01-02"))
		}
		fmt.Fprintf(w, "%s: %d networks from RIPE%s\n", r, len(nets), note)
		out = append(out, nets...)
	}
	return out
}

// validServers keeps the IPv4 addresses (canonical form) of what the OS
// reported as DNS servers: they end up in commands and files.
func validServers(in []string) []string {
	var out []string
	for _, s := range in {
		ip, err := config.ParseIPv4(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		// loopback (the stub of a local resolver), link-local, multicast and the like
		// are no server a route can be made to
		if a, perr := netip.ParseAddr(ip); perr != nil || badServer(a) != "" {
			continue
		}
		out = config.AddUnique(out, ip)
	}
	return out
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

// parseDefaultGW finds the physical default gateway in `netstat -rn` (macOS)
// or `ip route show default` (Linux) output: the first default route whose
// gateway is an IPv4 address on a non-VPN, non-virtual adapter.
func parseDefaultGW(out string) (Gateway, bool) {
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[0] != "default" {
			continue
		}
		gw, iface := f[1], f[3]
		if f[1] == "via" && len(f) >= 5 && f[3] == "dev" { // linux: default via GW dev IFACE
			gw, iface = f[2], f[4]
		}
		if ip := net.ParseIP(gw); ip == nil || ip.To4() == nil {
			continue
		}
		if netif.Classify(iface) == netif.KindPhysical {
			return Gateway{Iface: iface, Router: gw}, true
		}
	}
	return Gateway{}, false
}

// lookupIPv4 asks dns (one address, port 53; "" is the system resolver) for the
// IPv4 addresses of a name.
func lookupIPv4(ctx context.Context, dns, domain string) ([]netip.Addr, error) {
	ips, err := lookupIPFamily(ctx, dns, domain, "ip4")
	if err != nil {
		return nil, err
	}
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}
	return ips, nil
}

func lookupIPFamily(ctx context.Context, dns, domain, family string) ([]netip.Addr, error) {
	res := net.DefaultResolver
	if dns != "" {
		res = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp", net.JoinHostPort(dns, "53"))
		}}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return res.LookupNetIP(ctx, family, domain)
}

// resolveDomains turns names into /32 networks. Each name is asked of the
// servers in turn until one answers (none given: the system resolver). An
// answer in the range of fake-ip DNS (see fakeIPNet) is dropped and reported:
// it is not where the name lives. So is an address that is not one of a host
// (loopback, link-local, multicast...) and one that skip refuses (nil: none
// is); the reasons come back as dropped, to be shown as warnings.
//
// 198.18.0.0/15 is dropped from every answer. A range that a client config names
// is a guess about what the DNS of that client answers, so it applies only to
// what the system resolver answered, never to a server asked explicitly (the
// provider, the corp DNS through its /32). With warnOnly (the rules for corp and
// through the home VPN, where a missing route is a leak or a lost resource) the
// route is made anyway and a warning is added to dropped.
func (m *Manager) resolveDomains(domains, servers []string, skip func(netip.Addr) string, warnOnly bool, w io.Writer) (cidrs, dropped []string) {
	return m.resolveProxyDomains(domains, servers, skip, warnOnly, w, nil, "")
}

func (m *Manager) resolveProxyDomains(domains, servers []string, skip func(netip.Addr) string, warnOnly bool, w io.Writer, proxy *proxyPlan, iface string) (cidrs, dropped []string) {
	lookup := m.lookup
	if lookup == nil {
		lookup = lookupIPv4
	}
	if len(servers) == 0 {
		servers = []string{""}
	}
	var fake []string
	for _, d := range domains {
		var ips []netip.Addr
		var err error
		selectedDNS := ""
		for _, s := range servers {
			if ips, err = lookup(m.ctx, s, d); err == nil {
				selectedDNS = s
				break
			}
		}
		if err != nil {
			fmt.Fprintf(w, "  ! cannot resolve %s: %v\n", d, err)
			if proxy != nil {
				proxy.skipped++
			}
			continue
		}
		routed := 0
		for _, ip := range ips {
			if fakeIPNet.Contains(ip.Unmap()) {
				fake = append(fake, d+"="+ip.String()+" ["+fakeIPNet.String()+"]")
				continue
			}
			if x := extraRangeOf(ip); x != "" && selectedDNS == "" {
				if !warnOnly {
					fake = append(fake, d+"="+ip.String()+" ["+x+"]")
					continue
				}
				dropped = append(dropped, fmt.Sprintf("%s resolves to %s, in the fake-ip range %s: the route is made anyway, check that it is the real address", d, ip, x))
			}
			if why := badServer(ip); why != "" {
				dropped = append(dropped, fmt.Sprintf("%s resolves to %s (%s): no route for it", d, ip, why))
				continue
			}
			if skip != nil {
				if why := skip(ip); why != "" {
					dropped = append(dropped, fmt.Sprintf("%s resolves to %s (%s): no /32 route for it, the rule that covers it decides", d, ip, why))
					continue
				}
			}
			cidrs = config.AddUnique(cidrs, ip.String()+"/32")
			routed++
		}
		if proxy != nil {
			if routed != 0 && routed == len(ips) && config.ValidZone(d) &&
				(!proxy.checkIPv6 || noIPv6Answer(m.ctx, selectedDNS, d)) {
				proxy.domains = append(proxy.domains, proxyDomain{name: d, iface: iface, addrs: ips})
			} else {
				proxy.skipped++
				fmt.Fprintf(w, "  ! proxy bypass skipped for %s: a matching route could not be confirmed for all addresses\n", d)
			}
		}
	}
	if len(fake) > 0 {
		fmt.Fprintf(w, "  ! fake-ip answers (198.18.0.0/15 and the ranges of running clients) dropped, a name behind them cannot be routed by its address: %s\n", strings.Join(fake, ", "))
	}
	return cidrs, dropped
}

// parseSCArray returns the items of "key : <array> { 0 : a  1 : b }" in scutil output.
func parseSCArray(out, key string) []string {
	var res []string
	in := false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case !in:
			in = strings.HasPrefix(l, key+" : <array>")
		case l == "}":
			return res
		default:
			if _, v, ok := strings.Cut(l, " : "); ok {
				res = append(res, strings.TrimSpace(v))
			}
		}
	}
	return res
}

// resolverMarker tags per-domain DNS files written by vpnsplit, so files
// written by anything else are never touched.
const resolverMarker = "# added by vpnsplit, removed by `vpnsplit reset`"

// parseResolvectl returns the values of `resolvectl dns|domain <link>`
// output: "Link 5 (tun0): 10.226.0.5 10.224.0.5".
func parseResolvectl(out string) []string {
	_, v, ok := strings.Cut(out, "): ")
	if !ok {
		return nil
	}
	return strings.Fields(v)
}

// parseResolvConf returns nameservers and search domains of resolv.conf.
func parseResolvConf(s string) (servers, search []string) {
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			if ip := net.ParseIP(f[1]); ip != nil && ip.To4() != nil {
				servers = append(servers, f[1])
			}
		case "search", "domain":
			search = append(search, f[1:]...)
		}
	}
	return servers, search
}

// ident is how an adapter takes part in Sig: its name, its index (a VPN that
// reconnects under the same name usually gets a new one, and its routes went
// with the old adapter) and a hash of its addresses (the journal keeps Sig as
// one bounded string).
func ident(ok bool, i netif.Info) string {
	if !ok {
		return "-"
	}
	addrs := append([]string(nil), i.Addrs...)
	sort.Strings(addrs) // the OS may list the same addresses in another order
	h := fnv.New32a()
	h.Write([]byte(strings.Join(addrs, ",")))
	v6 := "" // whether it has IPv6 changes the plan (::/1 routes); the addresses themselves do not (privacy addresses change daily)
	if i.HasV6() {
		v6 = "+6"
	}
	return fmt.Sprintf("%s#%d@%x%s", i.Name, i.Index, h.Sum32(), v6)
}

// parseScutilDNS reads the DNS servers that `scutil --dns` lists for the
// adapter iface: the resolvers whose "if_index" names it ("if_index : 6 (en0)").
func parseScutilDNS(out, iface string) []string {
	var servers []string
	var cur []string
	match := false
	flush := func() {
		if match {
			for _, s := range cur {
				servers = config.AddUnique(servers, s)
			}
		}
		cur, match = nil, false
	}
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "resolver #"):
			flush()
		case strings.HasPrefix(t, "nameserver["):
			if _, v, ok := strings.Cut(t, " : "); ok {
				cur = append(cur, strings.TrimSpace(v))
			}
		case strings.HasPrefix(t, "if_index"):
			if _, v, ok := strings.Cut(t, "("); ok {
				match = strings.TrimSuffix(strings.TrimSpace(v), ")") == iface
			}
		}
	}
	flush()
	return servers
}
