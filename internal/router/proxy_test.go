package router

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/UniQlow17/vpnsplit/internal/clientcfg"
	"github.com/UniQlow17/vpnsplit/internal/config"
)

type memProxyBackend struct {
	*memBackend
	current clientcfg.ManualProxy
	onWrite func(string) error
}

func (b *memProxyBackend) readManualProxy() (clientcfg.ManualProxy, error) { return b.current, nil }

func (b *memProxyBackend) writeProxyBypass(expected clientcfg.ManualProxy, next string) error {
	if b.current != expected {
		return clientcfg.ErrProxyChanged
	}
	b.current.Bypass = next
	if b.onWrite != nil {
		return b.onWrite(next)
	}
	return nil
}

func proxyRig(t *testing.T) (*applyRig, *memProxyBackend) {
	t.Helper()
	a := newApplyRigOS(t, "windows", nil)
	b := &memProxyBackend{memBackend: a.mb, current: clientcfg.ManualProxy{
		SID: "S-1-5-21-1-2-3-1001", ServerID: "test-local-proxy", Eligible: true, Bypass: "<local>",
	}}
	a.env.HomeOK, a.env.HomeProxy = false, true
	a.m.b = b
	a.m.detect = func(*config.Config) Env {
		e := *a.env
		e.proxy = b.current
		return e
	}
	return a, b
}

func TestProxyRulesApplyAfterRoutesAndRestoreBeforeRemoval(t *testing.T) {
	a, b := proxyRig(t)
	cfg := testCfg()
	cfg.Domains = []string{"corp.test", "unresolved.test"}
	cfg.DirectDomains = []string{"direct.test"}
	a.m.lookup = func(_ context.Context, _, name string) ([]netip.Addr, error) {
		switch name {
		case "corp.test":
			return []netip.Addr{netip.MustParseAddr("10.10.0.5")}, nil
		case "direct.test":
			return []netip.Addr{netip.MustParseAddr("203.0.113.19")}, nil
		default:
			return nil, errors.New("DNS unavailable")
		}
	}
	b.onWrite = func(next string) error {
		if !b.has("10.10.0.5/32", "wgcorp") || !b.has("203.0.113.19/32", "eth0") {
			t.Error("proxy changed before the matching routes were available")
		}
		if next != "<local>" {
			st := a.store.state()
			if st.ProxyBypass == nil || st.ProxyBypass.After != next {
				t.Fatal("proxy change was not journaled before writing")
			}
		}
		return nil
	}
	if err := a.m.Apply(cfg, io.Discard); err == nil || !strings.Contains(err.Error(), "1 rule(s) skipped") {
		t.Fatalf("expected an incomplete result for the unresolved domain, got %v", err)
	}
	for _, rule := range []string{"corp.test", "direct.test", "10.10.0.0/16", "203.0.113.12"} {
		if !strings.Contains(";"+b.current.Bypass+";", ";"+rule+";") {
			t.Errorf("expected bypass rule %s in %s", rule, b.current.Bypass)
		}
	}
	if strings.Contains(b.current.Bypass, "unresolved.test") || !a.m.detect(cfg).ProxyApplied(a.store.state()) {
		t.Fatal("proxy state should contain only configured rules that could be routed")
	}
	if b.has("0.0.0.0/1", "wghome") {
		t.Fatal("proxy must not get an IP default route")
	}
	rep, errs := a.m.Disable()
	if len(errs) != 0 || !rep.ProxyBypass || b.current.Bypass != "<local>" || a.store.state().ProxyBypass != nil {
		t.Fatalf("disable did not restore the original bypass list: %+v %v", rep, errs)
	}
}

func TestProxyBypassRecoversUncertainWriteAndPreservesExternalChange(t *testing.T) {
	for _, external := range []bool{false, true} {
		a, b := proxyRig(t)
		cfg := testCfg()
		b.onWrite = func(string) error { return errors.New("notification failed after setting bypass") }
		if err := a.m.Apply(cfg, io.Discard); err == nil || a.store.state().ProxyBypass == nil {
			t.Fatal("uncertain write must keep its journal")
		}
		b.onWrite = nil
		want := "<local>"
		if external {
			want = "changed.test"
			b.current.Bypass = want
		}
		_, errs := a.m.Disable()
		if len(errs) != 0 || b.current.Bypass != want || a.store.state().ProxyBypass != nil {
			t.Fatalf("external=%v: bypass=%q want %q, errors=%v", external, b.current.Bypass, want, errs)
		}
	}
}

func TestProxyBypassSkipsDomainWithCompetingRoute(t *testing.T) {
	p := &plan{proxy: &proxyPlan{domains: []proxyDomain{{
		name: "corp.test", iface: "corp", addrs: []netip.Addr{netip.MustParseAddr("10.10.0.1")},
	}}}}
	tbl := newTable([]OSRoute{
		{Dest: netip.MustParsePrefix("10.10.0.0/24"), Iface: "corp"},
		{Dest: netip.MustParsePrefix("10.10.0.1/32"), Iface: "wifi"},
	})
	if entries := proxyEntries(p, tbl, io.Discard); len(entries) != 0 {
		t.Fatalf("unsafe proxy bypass rules: %v", entries)
	}
}

func TestProxyResetKeepsRoutesWhenExternalListStillContainsOurEntries(t *testing.T) {
	a, b := proxyRig(t)
	a.apply(t, testCfg())
	original := b.current.Bypass
	b.current.Bypass += ";external.test"
	_, errs := a.m.Disable()
	if len(errs) == 0 || a.store.state().ProxyBypass == nil || !b.has("10.10.0.0/16", "wgcorp") {
		t.Fatal("conflicting external edit must preserve the bypass journal and supporting routes")
	}
	b.current.Bypass = original
	_, errs = a.m.Disable()
	if len(errs) != 0 || a.store.state().ProxyBypass != nil || b.has("10.10.0.0/16", "wgcorp") {
		t.Fatalf("retry should restore settings and remove supporting routes: %v", errs)
	}
}
