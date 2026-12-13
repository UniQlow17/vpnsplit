package router

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/UniQlow17/vpnsplit/internal/config"
)

func TestProxyKeepsRoutesThroughCorporateGateway(t *testing.T) {
	a, b := proxyRig(t)
	a.env.Corp.Name = "Ethernet 3"
	cfg := config.New()
	cfg.SplitDNS = false
	cfg.CorpDNS = "10.51.2.53"
	cfg.Domains = []string{"jira.corp.example"}
	cfg.DirectNetworks = []string{"10.51.3.29/32"} // CORP still wins this overlap.
	dnsRoute := viaGW("10.51.2.53/32", a.env.Corp.Name, "10.200.0.1")
	siteRoute := viaGW("10.51.3.0/24", a.env.Corp.Name, "10.200.0.1")
	b.routes = append(b.routes, dnsRoute, siteRoute)
	a.m.lookup = func(_ context.Context, dns, domain string) ([]netip.Addr, error) {
		if dns != cfg.CorpDNS || domain != cfg.Domains[0] {
			t.Fatalf("unexpected DNS query: %s via %s", domain, dns)
		}
		if b.adds != 0 {
			t.Fatalf("bootstrap created %d route(s) despite the existing DNS route", b.adds)
		}
		return []netip.Addr{netip.MustParseAddr("10.51.3.29")}, nil
	}
	a.apply(t, cfg)
	if b.adds != 0 || b.dels != 0 || len(a.store.state().Routes) != 0 {
		t.Fatal("apply must leave both routes through the corporate gateway in place")
	}
	bypass := ";" + b.current.Bypass + ";"
	if !strings.Contains(bypass, ";jira.corp.example;") || !strings.Contains(bypass, ";10.51.3.29;") {
		t.Fatalf("missing proxy bypass through existing corporate routes: %s", b.current.Bypass)
	}
	if _, errs := a.m.Disable(); len(errs) != 0 || b.dels != 0 || len(b.routes) != 2 {
		t.Fatalf("disabling split must keep the corporate client's routes: %v", errs)
	}
}

func TestProxyPlansCorporateDNSRouteWhenNeeded(t *testing.T) {
	a := newApplyRigOS(t, "windows", nil)
	a.env.HomeOK, a.env.HomeProxy = false, true
	cfg := config.New()
	cfg.CorpDNS, cfg.Domains = "10.51.2.53", []string{"jira.corp.example"}
	dnsRoute := viaGW("10.51.2.53/32", a.env.Corp.Name, "10.200.0.1")
	dnsRoute.Metric = ownMetric
	journal := dnsRoute.toRoute()
	for _, tc := range []struct {
		name, gateway string
		table         *table
		state         *config.State
	}{
		{name: "unknown table"},
		{name: "journaled route", table: newTable([]OSRoute{dnsRoute}), state: &config.State{Routes: []config.Route{journal}}},
		{name: "explicit gateway", gateway: "10.200.0.3", table: newTable([]OSRoute{dnsRoute})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.CorpGateway = tc.gateway
			bootstrap := a.m.bootstrapPlan(cfg, *a.env, tc.state, tc.table, nil)
			if bootstrap == nil || len(bootstrap.routes) != 1 || bootstrap.routes[0].Dest != dnsRoute.Dest.String() || bootstrap.routes[0].Gateway != tc.gateway {
				t.Fatalf("bootstrap did not plan the needed DNS route: %+v", bootstrap)
			}
			a.m.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return nil, nil }
			full := a.m.buildPlan(cfg, *a.env, tc.state, tc.table, nil, io.Discard)
			if len(full.routes) != 1 || full.routes[0].Dest != dnsRoute.Dest.String() || full.routes[0].Gateway != tc.gateway {
				t.Fatalf("full plan did not retain the needed DNS route: %+v", full.routes)
			}
		})
	}
}
