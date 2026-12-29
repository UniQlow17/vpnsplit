package router

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UniQlow17/vpnsplit/internal/config"
)

// forwarderLive is set while the stub listens: darwin resolver files then
// point at it, so a mask lookup can pin a /32 before the answer is returned.
var forwarderLive atomic.Bool

// The live session answers corp and direct zones itself: the OS asks
// 127.0.0.1:53535, the answer is fetched from the real server, and a /32 is
// installed before the answer is returned. Direct answers go to the physical
// gateway, past every VPN.
const (
	forwarderIP      = "127.0.0.1"
	forwarderPort    = "53535"
	forwarderAddr    = forwarderIP + ":" + forwarderPort
	maxLearned       = 8192
	forwarderWorkers = 16
	dnsCacheMax      = 512
	dnsCacheTTL      = 30 * time.Second
)

type splitConfig struct {
	corpZones, directZones []string
	corpDNS, directDNS     []string
	corpRoute, directRoute config.Route
	corpNets               []netip.Prefix
}

type dnsCacheEntry struct {
	resp  []byte
	until time.Time
}

type splitForwarder struct {
	pc     net.PacketConn
	cfg    atomic.Pointer[splitConfig]
	pin    func(config.Route) error
	stop   context.CancelFunc
	wg     sync.WaitGroup
	jobs   chan dnsJob
	cache  sync.Map // qname|qtype -> dnsCacheEntry
	ncache atomic.Int32
}

type dnsJob struct {
	addr net.Addr
	req  []byte
}

func (m *Manager) useForwarder() bool {
	_, real := m.b.(osBackend)
	return real && m.goos == "darwin" && !m.oneShot
}

func withForwarderSig(sig string) string {
	if sig == "" {
		return sig
	}
	var out []string
	for _, g := range strings.Split(sig, ";") {
		parts := strings.SplitN(g, "|", 3)
		if len(parts) < 3 {
			out = append(out, g+"+fwd")
			continue
		}
		out = append(out, parts[0]+"|"+parts[1]+"+fwd|"+parts[2])
	}
	return strings.Join(out, ";")
}

func (m *Manager) startForwarder(cfg splitConfig) error {
	if !m.useForwarder() {
		return nil
	}
	m.fwdMu.Lock()
	defer m.fwdMu.Unlock()
	if m.fwd != nil {
		m.fwd.cfg.Store(&cfg)
		m.fwd.cache = sync.Map{}
		m.fwd.ncache.Store(0)
		return nil
	}
	pc, err := net.ListenPacket("udp", forwarderAddr)
	if err != nil {
		return fmt.Errorf("dns forwarder: %w", err)
	}
	ctx, cancel := context.WithCancel(m.ctx)
	f := &splitForwarder{pc: pc, pin: m.learnRoute, stop: cancel, jobs: make(chan dnsJob, 128)}
	f.cfg.Store(&cfg)
	m.fwd = f
	forwarderLive.Store(true)
	for i := 0; i < forwarderWorkers; i++ {
		f.wg.Add(1)
		go f.work(ctx)
	}
	f.wg.Add(1)
	go f.serve(ctx)
	return nil
}

func (m *Manager) stopForwarder() {
	m.fwdMu.Lock()
	f := m.fwd
	m.fwd = nil
	m.fwdMu.Unlock()
	forwarderLive.Store(false)
	if f != nil {
		f.stop()
		_ = f.pc.Close()
		f.wg.Wait()
	}
	m.learnMu.Lock()
	m.learned = nil
	m.learnMu.Unlock()
}

func (f *splitForwarder) serve(ctx context.Context) {
	defer f.wg.Done()
	buf := make([]byte, 4096)
	for {
		_ = f.pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, addr, err := f.pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		req := append([]byte(nil), buf[:n]...)
		select {
		case f.jobs <- dnsJob{addr: addr, req: req}:
		case <-ctx.Done():
			return
		}
	}
}

func (f *splitForwarder) work(ctx context.Context) {
	defer f.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-f.jobs:
			f.reply(job.addr, job.req)
		}
	}
}

func (f *splitForwarder) reply(addr net.Addr, req []byte) {
	cfg := f.cfg.Load()
	if cfg == nil {
		return
	}
	name, qtype, err := dnsQuestion(req)
	if err != nil {
		return
	}
	via, servers := cfg.pick(name)
	if via == "" || len(servers) == 0 {
		return
	}
	resp := f.cached(name, qtype, req)
	if resp == nil {
		resp, err = exchangeDNS(servers, req)
		if err != nil {
			return
		}
		f.storeCache(name, qtype, resp)
	}
	for _, ip := range dnsAAnswers(resp) {
		if r, ok := cfg.routeFor(via, ip); ok && f.pin != nil {
			_ = f.pin(r)
		}
	}
	_, _ = f.pc.WriteTo(resp, addr)
}

func (f *splitForwarder) cached(name string, qtype uint16, req []byte) []byte {
	v, ok := f.cache.Load(cacheKey(name, qtype))
	if !ok {
		return nil
	}
	e := v.(dnsCacheEntry)
	if time.Now().After(e.until) {
		f.cache.Delete(cacheKey(name, qtype))
		return nil
	}
	resp := append([]byte(nil), e.resp...)
	if len(resp) >= 2 && len(req) >= 2 {
		resp[0], resp[1] = req[0], req[1]
	}
	return resp
}

func (f *splitForwarder) storeCache(name string, qtype uint16, resp []byte) {
	if len(resp) < 12 || f.ncache.Load() >= dnsCacheMax {
		return
	}
	key := cacheKey(name, qtype)
	if _, loaded := f.cache.LoadOrStore(key, dnsCacheEntry{resp: append([]byte(nil), resp...), until: time.Now().Add(dnsCacheTTL)}); !loaded {
		f.ncache.Add(1)
	}
}

func cacheKey(name string, qtype uint16) string {
	return strings.ToLower(strings.TrimSuffix(name, ".")) + "|" + strconv.Itoa(int(qtype))
}

// splitStubMissing: resolver files point at the live stub, but nothing is
// listening. A restarted watch would otherwise leave those files in place
// and never start the stub, because the plan signature did not change.
func splitStubMissing(ids []string) bool {
	if forwarderLive.Load() {
		return false
	}
	pointed := false
	for _, id := range ids {
		b, err := os.ReadFile(id)
		if err != nil {
			continue
		}
		if strings.Contains(string(b), "port "+forwarderPort) {
			pointed = true
			break
		}
	}
	if !pointed {
		return false
	}
	pc, err := net.ListenPacket("udp", forwarderAddr)
	if err != nil {
		return false
	}
	_ = pc.Close()
	return true
}

func (c *splitConfig) pick(name string) (via string, servers []string) {
	corp := longestZone(name, c.corpZones)
	direct := longestZone(name, c.directZones)
	switch {
	case corp != "" && (direct == "" || len(corp) >= len(direct)):
		return ViaCorp, c.corpDNS
	case direct != "":
		return ViaDirect, c.directDNS
	}
	return "", nil
}

func (c *splitConfig) routeFor(via string, ip netip.Addr) (config.Route, bool) {
	if why := badServer(ip); why != "" || fakeIPNet.Contains(ip) {
		return config.Route{}, false
	}
	if via == ViaDirect {
		for _, n := range c.corpNets {
			if n.Contains(ip) {
				return config.Route{}, false
			}
		}
		r := c.directRoute
		r.Dest = ip.String() + "/32"
		return r, r.Iface != ""
	}
	r := c.corpRoute
	r.Dest = ip.String() + "/32"
	return r, r.Iface != ""
}

func longestZone(name string, zones []string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	best := ""
	for _, z := range zones {
		z = strings.TrimSuffix(strings.ToLower(z), ".")
		if z == "" {
			continue
		}
		if name == z || strings.HasSuffix(name, "."+z) {
			if len(z) > len(best) {
				best = z
			}
		}
	}
	return best
}

func exchangeDNS(servers []string, req []byte) ([]byte, error) {
	var last error
	for _, s := range servers {
		conn, err := net.DialTimeout("udp", net.JoinHostPort(s, "53"), 2*time.Second)
		if err != nil {
			last = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = conn.Write(req); err != nil {
			last = err
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err != nil {
			last = err
			continue
		}
		return buf[:n], nil
	}
	if last == nil {
		last = fmt.Errorf("no DNS server")
	}
	return nil, last
}

func dnsQuestion(msg []byte) (string, uint16, error) {
	if len(msg) < 12 {
		return "", 0, fmt.Errorf("short DNS message")
	}
	name, off, err := dnsName(msg, 12)
	if err != nil || off+4 > len(msg) {
		return "", 0, fmt.Errorf("bad DNS question")
	}
	return name, binary.BigEndian.Uint16(msg[off : off+2]), nil
}

func dnsAAnswers(msg []byte) []netip.Addr {
	if len(msg) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		_, off, err = dnsName(msg, off)
		if err != nil || off+4 > len(msg) {
			return nil
		}
		off += 4
	}
	var out []netip.Addr
	for i := 0; i < an; i++ {
		_, off, err = dnsName(msg, off)
		if err != nil || off+10 > len(msg) {
			return out
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return out
		}
		if typ == 1 && rdlen == 4 {
			out = append(out, netip.AddrFrom4([4]byte(msg[off:off+4])))
		}
		off += rdlen
	}
	return out
}

func dnsName(msg []byte, off int) (string, int, error) {
	var parts []string
	seen := 0
	for {
		if off >= len(msg) || seen > 128 {
			return "", 0, fmt.Errorf("bad DNS name")
		}
		n := int(msg[off])
		if n == 0 {
			return strings.Join(parts, "."), off + 1, nil
		}
		if n&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("bad DNS pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			rest, _, err := dnsName(msg, ptr)
			if err != nil {
				return "", 0, err
			}
			if rest != "" {
				parts = append(parts, rest)
			}
			return strings.Join(parts, "."), off + 2, nil
		}
		off++
		if n > 63 || off+n > len(msg) {
			return "", 0, fmt.Errorf("bad DNS label")
		}
		parts = append(parts, string(msg[off:off+n]))
		off += n
		seen++
	}
}

func (m *Manager) learnRoute(r config.Route) error {
	if err := config.ValidateRoute(r); err != nil {
		return err
	}
	if m.closed.Load() {
		return errClosed
	}
	r.Metric = ownMetric
	m.learnMu.Lock()
	for _, have := range m.learned {
		if have.Dest == r.Dest {
			m.learnMu.Unlock()
			return nil
		}
	}
	if len(m.learned) >= maxLearned {
		m.learnMu.Unlock()
		return fmt.Errorf("too many learned routes")
	}
	m.learned = append(m.learned, r)
	m.learnMu.Unlock()

	m.jMu.Lock()
	st, _, status := m.store.Load()
	if statusErr(status) != nil || st == nil {
		m.jMu.Unlock()
		return fmt.Errorf("journal unavailable")
	}
	have := false
	for _, jr := range st.Routes {
		if jr.Dest == r.Dest {
			have = true
			break
		}
	}
	if !have {
		if len(st.Routes) >= maxLearned+64 {
			m.jMu.Unlock()
			return fmt.Errorf("too many learned routes")
		}
		st.Routes = append(st.Routes, r)
		if err := m.saveLocked(st); err != nil {
			m.jMu.Unlock()
			return err
		}
	}
	m.jMu.Unlock()
	if err := m.b.AddRoute(r); err != nil && !errors.Is(err, errExists) {
		return err
	}
	m.notePlanned([]config.Route{r})
	return nil
}
