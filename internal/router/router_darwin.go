//go:build darwin

package router

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/UniQlow17/vpnsplit/internal/config"
	"github.com/UniQlow17/vpnsplit/internal/sysexec"
)

// PrivHint tells the user how to get the rights Apply and Reset need.
const PrivHint = "run with sudo"

// IsPrivileged reports whether routes can be changed.
func IsPrivileged() bool { return os.Geteuid() == 0 }

func routeCmd(args ...string) error {
	out, err := sysexec.Command("route", append([]string{"-n"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("route %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

const (
	// ownMetric is only recorded in the journal: BSD routes have no metric.
	ownMetric = 1
	// routesTagged stays false: netstat shows PROTO2 as "2" only on some of
	// our routes (/1 and a few /32s often have no "2"), so the tag cannot
	// decide ownership. The table is still read, so a missing journal route
	// is noticed and put back.
	routesTagged = false
)

// listRoutes reads the IPv4 table from `netstat -rn`. Darwin has no metric;
// every route is reported with ownMetric so the journal key matches.
func listRoutes() ([]OSRoute, error) {
	out, err := sysexec.Command("netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return nil, err
	}
	return parseDarwinNetstat(string(out)), nil
}

func parseDarwinNetstat(out string) []OSRoute {
	var routes []OSRoute
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		dest, ok := parseDarwinDest(f[0])
		if !ok {
			continue
		}
		iface := f[3]
		if iface == "" || strings.HasPrefix(iface, "link#") {
			continue
		}
		r := OSRoute{Dest: dest, Iface: iface, Metric: ownMetric, Ours: strings.Contains(f[2], "2")}
		if ip, err := netip.ParseAddr(f[1]); err == nil && ip.Is4() {
			r.Gateway = ip
		}
		routes = append(routes, r)
	}
	return routes
}

func parseDarwinDest(s string) (netip.Prefix, bool) {
	if s == "default" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	ip, bits := s, -1
	if host, mask, ok := strings.Cut(s, "/"); ok {
		n, err := strconv.Atoi(mask)
		if err != nil || n < 0 || n > 32 {
			return netip.Prefix{}, false
		}
		ip, bits = host, n
	}
	parts := strings.Split(ip, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Prefix{}, false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return netip.Prefix{}, false
		}
	}
	if bits < 0 {
		bits = 8 * len(parts)
		if len(parts) == 4 {
			bits = 32
		}
	}
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	addr, err := netip.ParseAddr(strings.Join(parts, "."))
	if err != nil || !addr.Is4() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func addRoute(r config.Route) error {
	if err := config.ValidateRoute(r); err != nil {
		return err
	}
	err := addRouteCmd(r, true)
	if err != nil && strings.Contains(err.Error(), "bad keyword") {
		err = addRouteCmd(r, false) // a route(8) without -proto2: untagged, but there (see bsdOwns)
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "exists") {
		return fmt.Errorf("%w: %v", errExists, err)
	}
	return err
}

// v6Halves: whether ::/1 and 8000::/1 are planned for the home VPN. Not on
// macOS until route(8) with -inet6 has been tried there (the commands below are
// ready for it): the leak is announced instead (see V6Status).
const v6Halves = false

// addRouteCmd runs `route add`; -proto2 sets RTF_PROTO2 (0x4000), a flag the
// kernel keeps and `netstat -rn` shows as "2". Nothing else in the system
// sets it for routes of this kind, which tells our routes from the clients'.
func addRouteCmd(r config.Route, tag bool) error {
	args := append([]string{"add"}, netArgs(r.Dest)...)
	if r.Gateway != "" {
		args = append(args, r.Gateway)
	} else {
		args = append(args, "-interface", r.Iface)
	}
	if tag {
		args = append(args, "-proto2")
	}
	return routeCmd(args...)
}

// delRoute removes only our route. `route delete` takes a destination and a
// next hop, nothing that says whose route it is, so the route is looked at
// first (`route -n get`): it is removed if it has the next hop (or, on-link,
// the adapter) of the journal and our tag RTF_PROTO2. A route of a client to the
// same destination through another gateway, or without the tag, stays. Where
// the route tool has no -proto2 the tag is not asked for (see bsdOwns).
func delRoute(r config.Route) error {
	if err := config.ValidateRoute(r); err != nil {
		return err
	}
	if _, found, err := ifaceByName(r.Iface); err != nil {
		return err
	} else if !found && r.Gateway == "" {
		return nil // the tunnel is gone and took its routes with it
	}
	out, err := sysexec.Command("route", append([]string{"-n", "get"}, netArgs(r.Dest)...)...).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "not in table") {
			return nil
		}
		return fmt.Errorf("route get %s: %s", r.Dest, strings.TrimSpace(string(out)))
	}
	if !bsdOwns(parseRouteGet(string(out)), r, routeToolHasProto2()) {
		return nil // not the route we added: somebody else's to the same place
	}
	if r.Gateway != "" {
		err = routeCmd(append(append([]string{"delete"}, netArgs(r.Dest)...), r.Gateway)...)
	} else {
		err = routeCmd(append(append([]string{"delete"}, netArgs(r.Dest)...), "-interface", r.Iface)...)
	}
	if err != nil && strings.Contains(err.Error(), "not in table") {
		return nil
	}
	return err
}

var proto2Once struct {
	sync.Once
	ok bool
}

// routeToolHasProto2 reports whether route(8) knows the -proto2 modifier (it is
// a keyword in its table: the string is in the binary). It is true when that
// cannot be found out, which is the safe answer: the tag is then required.
func routeToolHasProto2() bool {
	proto2Once.Do(func() {
		proto2Once.ok = true
		path, err := sysexec.LookPath("route")
		if err != nil {
			return
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return
		}
		proto2Once.ok = bytes.Contains(b, []byte("proto2"))
	})
	return proto2Once.ok
}

// physicalGateway is the default route of Wi-Fi/Ethernet; it stays in the
// table (as a scoped default) even when a VPN takes over the default route.
func physicalGateway() (Gateway, bool) {
	out, err := sysexec.Command("netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return Gateway{}, false
	}
	return parseDefaultGW(string(out))
}

// ifaceFor is the adapter the OS uses to reach ip.
func ifaceFor(ip string) string {
	out, _ := sysexec.Command("route", "-n", "get", ip).Output()
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "interface:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// corpDNS finds DNS servers reachable through the corp adapter and the
// domains they serve. Corp clients register them with the system (Check Point
// puts them on the Wi-Fi service), and they stay there even when another VPN
// takes over the system DNS.
func corpDNS(corpIface string) (servers, zones []string) {
	cmd := sysexec.Command("scutil")
	cmd.Stdin = strings.NewReader("list .*/DNS\n")
	keys, err := cmd.Output()
	if err != nil {
		return nil, nil
	}
	for _, l := range strings.Split(string(keys), "\n") {
		_, key, ok := strings.Cut(l, " = ")
		if !ok || !strings.Contains(key, "/Service/") {
			continue
		}
		cmd := sysexec.Command("scutil")
		cmd.Stdin = strings.NewReader("show " + strings.TrimSpace(key) + "\n")
		out, err := cmd.Output()
		if err != nil {
			continue
		}
		var mine []string
		for _, s := range parseSCArray(string(out), "ServerAddresses") {
			if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && ifaceFor(s) == corpIface {
				mine = append(mine, s)
			}
		}
		if len(mine) == 0 {
			continue
		}
		for _, s := range mine {
			servers = config.AddUnique(servers, s)
		}
		for _, k := range []string{"SearchDomains", "SupplementalMatchDomains"} {
			for _, d := range parseSCArray(string(out), k) {
				zones = config.AddUnique(zones, d)
			}
		}
	}
	return servers, zones
}

// resolverPlan: macOS reads per-domain DNS servers from /etc/resolver/<zone>;
// the journal holds the file paths.
func resolverPlan(_ string, _, zones, _ []string) []string {
	var ids []string
	for _, z := range zones {
		ids = append(ids, filepath.Join(resolverDir, z))
	}
	return ids
}

const resolverDir = "/etc/resolver"

// checkResolverPath: only <resolverDir>/<valid zone>, nothing else, is ever
// written or removed, whatever a journal or a DNS answer says.
func checkResolverPath(path string) error {
	if !config.ValidResolverEntry(path) || filepath.Dir(path) != resolverDir {
		return fmt.Errorf("invalid resolver file %q", path)
	}
	return nil
}

// ourFile reports whether path is a regular file written by vpnsplit.
// A symlink or anything else is never ours.
func ourFile(path string) (exists, ours bool, err error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if !fi.Mode().IsRegular() {
		return true, false, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return true, false, err
	}
	return true, strings.Contains(string(b), resolverMarker), nil
}

func addResolver(path string, servers []string) error {
	if err := checkResolverPath(path); err != nil {
		return err
	}
	if err := config.ValidateServers(servers); err != nil {
		return err
	}
	exists, ours, err := ourFile(path)
	if err != nil {
		return err
	}
	if exists && !ours {
		return fmt.Errorf("%w: %s exists and is not ours, left as is", errResolverExists, path)
	}
	if err := os.MkdirAll(resolverDir, 0o755); err != nil {
		return err
	}
	if exists {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	var b strings.Builder
	b.WriteString(resolverMarker + "\n")
	if forwarderLive.Load() {
		// Per-server port: a global "port" would send the fallback servers to
		// the stub as well. After kill -9 the next nameserver still answers.
		b.WriteString("nameserver " + forwarderIP + "." + stubPort() + "\n")
		n := 1
		for _, s := range servers {
			if n >= 3 {
				break
			}
			b.WriteString("nameserver " + s + "\n")
			n++
		}
	} else {
		for _, s := range servers {
			b.WriteString("nameserver " + s + "\n")
		}
	}
	// O_EXCL|O_NOFOLLOW: never write through a link planted at the path
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func delResolver(path string) error {
	if err := checkResolverPath(path); err != nil {
		return err
	}
	if _, ours, err := ourFile(path); err != nil || !ours {
		return nil // gone, or replaced by someone else
	}
	return os.Remove(path)
}

// MissingResolvers lists the resolver files of the journal that are gone or are
// not ours any more.
func (osBackend) MissingResolvers(ids []string) ([]string, error) {
	var missing []string
	for _, id := range ids {
		if checkResolverPath(id) != nil {
			continue
		}
		_, ours, err := ourFile(id)
		if err != nil {
			return nil, err
		}
		if !ours {
			missing = append(missing, id)
		}
	}
	return missing, nil
}

func flushDNS() {
	_ = sysexec.Command("dscacheutil", "-flushcache").Run()
	_ = sysexec.Command("killall", "-HUP", "mDNSResponder").Run()
}

// ListResolvers lists the files of /etc/resolver by their paths; a file with
// our marker is ours.
func (osBackend) ListResolvers() ([]OSResolver, error) {
	ents, err := os.ReadDir(resolverDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var res []OSResolver
	for _, e := range ents {
		p := filepath.Join(resolverDir, e.Name())
		_, ours, _ := ourFile(p)
		res = append(res, OSResolver{ID: p, Ours: ours})
	}
	return res, nil
}

// resolversLostOnReboot: the entries stay in the system after a restart.
func (osBackend) resolversLostOnReboot() bool { return false }

// restDNS is false: /etc/resolver holds domains only ("." is not one of them),
// and the other way to send everything else to the DNS of a VPN is to change
// the DNS of a network service with scutil/networksetup, which belongs to the
// VPN client and the user and cannot be put back reliably after a crash. The
// rest of the DNS stays with the system.
const restDNS = false

// physicalDNS reads the DNS servers of the adapter from `scutil --dns`.
func physicalDNS(iface string) []string {
	out, err := sysexec.Command("scutil", "--dns").Output()
	if err != nil {
		return nil
	}
	return parseScutilDNS(string(out), iface)
}
