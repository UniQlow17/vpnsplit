package router

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UniQlow17/vpnsplit/internal/config"
)

// forwarderLive is set while the stub listens: OS DNS entries then point at
// it, so a mask lookup can pin a /32 before the answer is returned.
var forwarderLive atomic.Bool

// The live session answers corp and direct zones itself: the OS asks the
// local stub, the answer is fetched from the real server, and a /32 is
// installed before the answer is returned. Direct answers go to the physical
// gateway, past every VPN.
const (
	forwarderIP      = "127.0.0.1"
	maxLearned       = 8192
	forwarderWorkers = 16
	dnsCacheMax      = 512
	dnsCacheTTL      = 30 * time.Second
	dnsTypeAAAA      = 28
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
	ln     net.Listener
	cfg    atomic.Pointer[splitConfig]
	pin    func(config.Route) error
	stop   context.CancelFunc
	wg     sync.WaitGroup
	jobs   chan dnsJob
	cache  sync.Map // qname|qtype -> dnsCacheEntry
	ncache atomic.Int32
}

type dnsJob struct {
	req   []byte
	reply func([]byte)
}

func (m *Manager) useForwarder() bool {
	_, real := m.b.(osBackend)
	switch m.goos {
	case "darwin", "windows", "linux":
		return real && !m.oneShot
	}
	return false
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
		m.fwd.cache.Clear()
		m.fwd.ncache.Store(0)
		return pinLinkDNS(cfg)
	}
	addr := stubListenAddr()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("dns forwarder: %w", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("dns forwarder tcp: %w", err)
	}
	ctx, cancel := context.WithCancel(m.ctx)
	f := &splitForwarder{pc: pc, ln: ln, pin: m.learnRoute, stop: cancel, jobs: make(chan dnsJob, 128)}
	f.cfg.Store(&cfg)
	m.fwd = f
	forwarderLive.Store(true)
	if err := pinLinkDNS(cfg); err != nil {
		forwarderLive.Store(false)
		cancel()
		_ = pc.Close()
		_ = ln.Close()
		m.fwd = nil
		unpinLinkDNS()
		return err
	}
	for i := 0; i < forwarderWorkers; i++ {
		f.wg.Add(1)
		go f.work(ctx)
	}
	f.wg.Add(1)
	go f.serve(ctx)
	f.wg.Add(1)
	go f.serveTCP(ctx)
	return nil
}

func (m *Manager) stopForwarder() {
	m.fwdMu.Lock()
	f := m.fwd
	m.fwd = nil
	m.fwdMu.Unlock()
	forwarderLive.Store(false)
	unpinLinkDNS()
	if f != nil {
		f.stop()
		_ = f.pc.Close()
		if f.ln != nil {
			_ = f.ln.Close()
		}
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
		from := addr
		select {
		case f.jobs <- dnsJob{req: req, reply: func(resp []byte) { _, _ = f.pc.WriteTo(resp, from) }}:
		case <-ctx.Done():
			return
		}
	}
}

func (f *splitForwarder) serveTCP(ctx context.Context) {
	defer f.wg.Done()
	for {
		_ = f.ln.(*net.TCPListener).SetDeadline(time.Now().Add(500 * time.Millisecond))
		conn, err := f.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		f.wg.Add(1)
		go f.serveTCPConn(ctx, conn)
	}
}

func (f *splitForwarder) serveTCPConn(ctx context.Context, conn net.Conn) {
	defer f.wg.Done()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 || n > 65535 {
		return
	}
	req := make([]byte, n)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	done := make(chan struct{})
	select {
	case f.jobs <- dnsJob{req: req, reply: func(resp []byte) {
		var out [2]byte
		binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
		_, _ = conn.Write(out[:])
		_, _ = conn.Write(resp)
		close(done)
	}}:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
	}
}

func (f *splitForwarder) work(ctx context.Context) {
	defer f.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-f.jobs:
			f.reply(job)
		}
	}
}

func (f *splitForwarder) reply(job dnsJob) {
	cfg := f.cfg.Load()
	if cfg == nil || job.reply == nil {
		return
	}
	req := job.req
	name, qtype, err := dnsQuestion(req)
	if err != nil {
		return
	}
	via, servers := cfg.pick(name)
	pin := via != ""
	if len(servers) == 0 {
		servers = cfg.directDNS
		if len(servers) == 0 {
			servers = cfg.corpDNS
		}
	}
	if len(servers) == 0 {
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
	if qtype == dnsTypeAAAA {
		resp = dnsNoData(req, resp)
	}
	if pin {
		for _, ip := range dnsAAnswers(resp) {
			if r, ok := cfg.routeFor(via, ip); ok && f.pin != nil {
				_ = f.pin(r)
			}
		}
	}
	job.reply(resp)
}

func (f *splitForwarder) cached(name string, qtype uint16, req []byte) []byte {
	v, ok := f.cache.Load(cacheKey(name, qtype))
	if !ok {
		return nil
	}
	e := v.(dnsCacheEntry)
	if time.Now().After(e.until) {
		if _, deleted := f.cache.LoadAndDelete(cacheKey(name, qtype)); deleted {
			f.ncache.Add(-1)
		}
		return nil
	}
	resp := append([]byte(nil), e.resp...)
	if len(resp) >= 2 && len(req) >= 2 {
		resp[0], resp[1] = req[0], req[1]
	}
	return resp
}

func (f *splitForwarder) storeCache(name string, qtype uint16, resp []byte) {
	if len(resp) < 12 {
		return
	}
	if f.ncache.Load() >= dnsCacheMax {
		f.evictExpired()
	}
	if f.ncache.Load() >= dnsCacheMax {
		return
	}
	key := cacheKey(name, qtype)
	if _, loaded := f.cache.LoadOrStore(key, dnsCacheEntry{resp: append([]byte(nil), resp...), until: time.Now().Add(dnsCacheTTL)}); !loaded {
		f.ncache.Add(1)
	}
}

func (f *splitForwarder) evictExpired() {
	now := time.Now()
	f.cache.Range(func(k, v any) bool {
		if now.After(v.(dnsCacheEntry).until) {
			if _, deleted := f.cache.LoadAndDelete(k); deleted {
				f.ncache.Add(-1)
			}
		}
		return true
	})
}

func cacheKey(name string, qtype uint16) string {
	return strings.ToLower(strings.TrimSuffix(name, ".")) + "|" + strconv.Itoa(int(qtype))
}

// splitStubMissing: OS DNS still points at the live stub, but this process is
// not serving it. A stranger on the same port does not count as our stub.
func splitStubMissing(ids []string) bool {
	if forwarderLive.Load() {
		return false
	}
	return stubDNSPointed(ids)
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
		if n < 2 || buf[0] != req[0] || buf[1] != req[1] {
			last = fmt.Errorf("DNS response id mismatch")
			continue
		}
		resp := buf[:n]
		if n >= 3 && resp[2]&0x02 != 0 {
			tcp, err := exchangeDNSTCP(s, req)
			if err != nil {
				last = err
				continue
			}
			return tcp, nil
		}
		return resp, nil
	}
	if last == nil {
		last = fmt.Errorf("no DNS server")
	}
	return nil, last
}

func exchangeDNSTCP(server string, req []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, "53"), 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(req)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 {
		return nil, fmt.Errorf("short DNS TCP response")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	if buf[0] != req[0] || buf[1] != req[1] {
		return nil, fmt.Errorf("DNS response id mismatch")
	}
	return buf, nil
}

// dnsNoData turns a successful AAAA answer into NODATA so the client uses the
// pinned A record. The product routes IPv4 only.
func dnsNoData(req, resp []byte) []byte {
	if len(resp) < 12 {
		return resp
	}
	if resp[3]&0x0f != 0 {
		return resp
	}
	_, off, err := dnsName(req, 12)
	if err != nil || off+4 > len(req) {
		return resp
	}
	out := append([]byte(nil), req[:off+4]...)
	out[2] = 0x81
	out[3] = 0x80
	out[6], out[7] = 0, 0
	out[8], out[9] = 0, 0
	out[10], out[11] = 0, 0
	return out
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
	return dnsNameAt(msg, off, 0)
}

func dnsNameAt(msg []byte, off, jumps int) (string, int, error) {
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
			if off+1 >= len(msg) || jumps >= 10 {
				return "", 0, fmt.Errorf("bad DNS pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			rest, _, err := dnsNameAt(msg, ptr, jumps+1)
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
	known := false
	for _, have := range m.learned {
		if have.Dest == r.Dest {
			known = true
			break
		}
	}
	if !known {
		if len(m.learned) >= maxLearned {
			m.learnMu.Unlock()
			return fmt.Errorf("too many learned routes")
		}
		m.learned = append(m.learned, r)
	}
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
		m.learnMu.Lock()
		kept := m.learned[:0]
		for _, have := range m.learned {
			if have.Dest != r.Dest {
				kept = append(kept, have)
			}
		}
		m.learned = kept
		m.learnMu.Unlock()
		return err
	}
	m.notePlanned([]config.Route{r})
	return nil
}

// releaseForwarder stops the live stub and points the remaining resolver
// files back at the real servers. Persistent watch leaves routes in place,
// so the files must not keep asking a process that is about to exit.
func (m *Manager) releaseForwarder() {
	m.stopForwarder()
	m.restoreStubDNS()
}

// restoreDeadStub puts real DNS back after a crash: recover and the next
// start must not leave names pointing at a stub that is gone.
func (m *Manager) restoreDeadStub(st *config.State) {
	if st == nil || forwarderLive.Load() || !stubDNSPointed(st.Resolvers) {
		return
	}
	m.restoreStubDNS()
}

func (m *Manager) restoreStubDNS() {
	cfg := m.forwarderReleaseConfig()
	m.jMu.Lock()
	defer m.jMu.Unlock()
	st, _, status := m.store.Load()
	if statusErr(status) != nil || st == nil {
		return
	}
	ok := true
	for _, id := range st.Resolvers {
		zone := zoneOfResolver(id)
		if zone == "." {
			continue
		}
		servers := cfg.directDNS
		if longestZone(zone, cfg.corpZones) != "" {
			servers = cfg.corpDNS
		}
		if len(servers) == 0 {
			ok = false
			continue
		}
		if err := m.b.AddResolver(id, servers); err != nil {
			ok = false
		}
	}
	if ok && strings.Contains(st.DNSSig, "+fwd") {
		st.DNSSig = strings.ReplaceAll(st.DNSSig, "+fwd", "")
		_ = m.saveLocked(st)
	}
}

// forwarderReleaseConfig is the last stub config, or the current rules and
// servers when watch exits before the first Apply of this process.
func (m *Manager) forwarderReleaseConfig() splitConfig {
	m.fwdMu.Lock()
	cfg := m.fwdCfg
	m.fwdMu.Unlock()
	if len(cfg.corpZones)+len(cfg.directZones) > 0 && (len(cfg.corpDNS) > 0 || len(cfg.directDNS) > 0) {
		return cfg
	}
	if _, real := m.b.(osBackend); !real {
		return cfg
	}
	c, err := config.Load()
	if err != nil || c == nil {
		return cfg
	}
	e := m.detect(c)
	if len(cfg.corpZones) == 0 {
		cfg.corpZones = zoneRules(c.Domains)
	}
	if len(cfg.directZones) == 0 {
		cfg.directZones = zoneRules(c.DirectDomains)
	}
	if len(cfg.corpDNS) == 0 {
		cfg.corpDNS, _ = m.corpServers(c, e)
	}
	if len(cfg.directDNS) == 0 {
		cfg.directDNS, _ = newAvoid().filterServers(m.directServers(e))
	}
	return cfg
}
