package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/UniQlow17/vpnsplit/internal/clientcfg"
	"github.com/UniQlow17/vpnsplit/internal/config"
)

type proxyBypassBackend interface {
	readManualProxy() (clientcfg.ManualProxy, error)
	writeProxyBypass(clientcfg.ManualProxy, string) error
}

func (osBackend) readManualProxy() (clientcfg.ManualProxy, error) {
	return clientcfg.ReadManualProxy()
}

func (osBackend) writeProxyBypass(expected clientcfg.ManualProxy, next string) error {
	return clientcfg.WriteProxyBypass(expected, next)
}

type proxyPlan struct {
	current   clientcfg.ManualProxy
	domains   []proxyDomain
	nets      map[string]bool
	checkIPv6 bool
	skipped   int
}

type proxyDomain struct {
	name, iface string
	addrs       []netip.Addr
}

// ProxyApplied reports whether the settings still match the journal.
func (e Env) ProxyApplied(st *config.State) bool {
	return e.HomeProxy && st != nil && st.ProxyBypass != nil &&
		e.proxy.SID == st.ProxyBypass.SID && e.proxy.Bypass == st.ProxyBypass.After
}

func (e Env) proxyHasIPv6() bool {
	if e.GWv6 {
		return true
	}
	for _, iface := range e.Ifs {
		if iface.HasV6() {
			return true
		}
	}
	return false
}

func noIPv6Answer(ctx context.Context, server, domain string) bool {
	ips, err := lookupIPFamily(ctx, server, domain, "ip6")
	var dnsErr *net.DNSError
	return (err == nil && len(ips) == 0) || (errors.As(err, &dnsErr) && dnsErr.IsNotFound)
}

func proxyEntries(p *plan, tbl *table, w io.Writer) []string {
	var entries []string
	for _, d := range p.proxy.domains {
		ok := true
		for _, addr := range d.addrs {
			addr = addr.Unmap()
			if !proxyRouteOn(tbl, netip.PrefixFrom(addr, addr.BitLen()), d.iface) {
				ok = false
				break
			}
		}
		if ok {
			entries = append(entries, d.name)
		} else {
			p.proxy.skipped++
			fmt.Fprintf(w, "  ! proxy bypass skipped for %s: the selected adapter does not route all its addresses\n", d.name)
		}
	}
	for _, r := range slices.Concat(p.routes, p.existingCorpHosts) {
		if !p.proxy.nets[r.Dest] || (r.Via != ViaCorp && r.Via != ViaDirect) {
			continue
		}
		prefix, err := netip.ParsePrefix(r.Dest)
		if err != nil || !proxyRouteOn(tbl, prefix, r.Iface) {
			p.proxy.skipped++
			fmt.Fprintf(w, "  ! proxy bypass skipped for %s: the selected adapter does not route this network\n", r.Dest)
			continue
		}
		if prefix.Bits() == prefix.Addr().BitLen() {
			entries = append(entries, prefix.Addr().String())
		} else {
			entries = append(entries, prefix.Masked().String())
		}
	}
	return entries
}

// Check the best route covering the prefix and any more specific routes in it.
// Equal-cost paths through a different adapter are ambiguous.
func proxyRouteOn(tbl *table, prefix netip.Prefix, iface string) bool {
	bits, metric, matches := -1, 0, false
	for _, r := range tbl.routes {
		n := r.Dest.Bits()
		if n > prefix.Bits() {
			if prefix.Contains(r.Dest.Addr()) && r.Iface != iface {
				return false
			}
			continue
		}
		if !r.Dest.Contains(prefix.Addr()) {
			continue
		}
		cost := r.Metric + r.IfMetric
		if n > bits || (n == bits && cost < metric) {
			bits, metric, matches = n, cost, r.Iface == iface
		} else if n == bits && cost == metric && r.Iface != iface {
			matches = false
		}
	}
	return matches
}

func mergeProxyBypass(current string, entries []string) string {
	seen := proxyBypassTokens(current)
	var added []string
	for _, entry := range entries {
		key := strings.ToLower(entry)
		if !seen[key] {
			seen[key] = true
			added = append(added, entry)
		}
	}
	if len(added) == 0 {
		return current
	}
	if current == "" || strings.HasSuffix(current, ";") {
		return current + strings.Join(added, ";")
	}
	return current + ";" + strings.Join(added, ";")
}

func proxyBypassTokens(bypass string) map[string]bool {
	tokens := make(map[string]bool)
	for _, entry := range strings.FieldsFunc(bypass, func(r rune) bool { return r == ';' || r == ',' }) {
		tokens[strings.ToLower(strings.TrimSpace(entry))] = true
	}
	return tokens
}

func (m *Manager) applyProxyBypass(out *config.State, p *proxyPlan, entries []string) (bool, error) {
	b, ok := m.b.(proxyBypassBackend)
	if !ok {
		return false, clientcfg.ErrProxyUnavailable
	}
	before := p.current.Bypass
	after := mergeProxyBypass(before, entries)
	if before == after {
		return false, nil
	}
	if len(utf16.Encode([]rune(after))) > clientcfg.MaxProxyBypassUnits {
		return false, errors.New("proxy bypass list exceeds the WinINET size limit")
	}
	entry := config.ProxyBypass{SID: p.current.SID, Before: before, After: after}
	if err := entry.Validate(); err != nil {
		return false, err
	}
	journal := *out
	journal.ProxyBypass, journal.Sig = &entry, pendingSig
	if err := m.save(&journal); err != nil {
		return false, fmt.Errorf("journal proxy bypass: %w", err)
	}
	if err := b.writeProxyBypass(p.current, after); err != nil {
		return false, fmt.Errorf("apply proxy bypass: %w", err)
	}
	out.ProxyBypass = &entry
	return true, nil
}

func (m *Manager) restoreProxyBypass(ctx context.Context, entry config.ProxyBypass) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := entry.Validate(); err != nil {
		return err
	}
	b, ok := m.b.(proxyBypassBackend)
	if !ok {
		return clientcfg.ErrProxyUnavailable
	}
	cur, err := b.readManualProxy()
	if err != nil {
		return err
	}
	if cur.SID != entry.SID {
		return fmt.Errorf("%w: run vpnsplit under the Windows user that applied the proxy rules", clientcfg.ErrProxyUnavailable)
	}
	switch cur.Bypass {
	case entry.Before:
		return nil
	case entry.After:
		return b.writeProxyBypass(cur, entry.Before)
	default:
		before, after := proxyBypassTokens(entry.Before), proxyBypassTokens(entry.After)
		for token := range proxyBypassTokens(cur.Bypass) {
			if after[token] && !before[token] {
				return errors.New("proxy bypass was edited externally and still contains vpnsplit entries; remove those exceptions or restore the previous list before retrying")
			}
		}
		return errNotOurs
	}
}
