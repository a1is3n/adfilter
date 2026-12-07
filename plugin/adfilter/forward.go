package adfilter

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/proxy"
	"github.com/coredns/coredns/plugin/pkg/transport"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/nodestatus"
)

// adforward, paneldeki koşullu yönlendirmeleri ve dış DNS sunucularını
// uygular. Zincirde cache'ten sonra, Corefile'daki forward'dan önce durur:
//
//	adfilter → cache → adforward → forward (UPSTREAM_1/2)
//
// Koşullu yönlendirmeye uyan ad yalnızca o sunuculara sorulur; hepsine
// ulaşılamazsa SERVFAIL döner (iç adlar dış çözümleyiciye sızmaz). Panelde dış
// DNS sunucusu varsa diğer adlar onlara sorulur; hepsi düşükse veya liste
// boşsa (acil durum yapılandırması dahil) Corefile'daki forward kullanılır.
const forwardPluginName = "adforward"

func init() { plugin.Register(forwardPluginName, setupForward) }

// shared, aynı sunucu bloğundaki adfilter ile adforward'ın ortak durumudur.
type shared struct {
	store *engine.Store
	rep   *nodeReport
}

var sharedByConfig sync.Map // *dnsserver.Config -> *shared

func setupForward(c *caddy.Controller) error {
	for c.Next() {
		if c.NextArg() || c.NextBlock() {
			return plugin.Error(forwardPluginName, c.ArgErr())
		}
	}
	cfg := dnsserver.GetConfig(c)
	v, ok := sharedByConfig.Load(cfg)
	if !ok {
		return plugin.Error(forwardPluginName, errors.New("aynı blokta adfilter yok"))
	}
	sh := v.(*shared)
	f := &Forwarder{Store: sh.store, HealthInterval: forwardHealthInterval}
	sh.rep.setDNSHealth(f.Health)
	ctx, cancel := context.WithCancel(context.Background())
	c.OnStartup(func() error {
		go f.run(ctx)
		return nil
	})
	c.OnShutdown(func() error {
		cancel()
		f.stopAll()
		return nil
	})
	cfg.AddPlugin(func(next plugin.Handler) plugin.Handler {
		f.Next = next
		return f
	})
	return nil
}

const (
	forwardMaxFails       = 2
	forwardTimeout        = 5 * time.Second
	forwardHealthInterval = 30 * time.Second
)

// Forwarder adforward'ın plugin.Handler'ıdır.
type Forwarder struct {
	Next           plugin.Handler
	Store          *engine.Store
	HealthInterval time.Duration

	mu      sync.Mutex
	snap    *engine.Snapshot // proxies'in kurulduğu snapshot
	proxies map[string]*proxy.Proxy
}

// Name plugin.Handler arayüzü içindir.
func (f *Forwarder) Name() string { return forwardPluginName }

// ServeDNS plugin.Handler arayüzü içindir.
func (f *Forwarder) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	snap := f.Store.Load()
	if snap == nil || (len(snap.Forwarders) == 0 && len(snap.Upstreams) == 0) {
		return plugin.NextOrFailure(f.Name(), f.Next, ctx, w, r)
	}
	state := request.Request{W: w, Req: r}
	servers, conditional := snap.Upstreams, false
	if qname, ok := domain.Normalize(state.Name()); ok {
		if _, srv, ok := snap.Forward(qname); ok {
			servers, conditional = srv, true
		}
	}
	if len(servers) == 0 {
		return plugin.NextOrFailure(f.Name(), f.Next, ctx, w, r)
	}
	ret, err := f.exchange(ctx, state, f.proxiesFor(snap, servers))
	if err != nil {
		if !conditional {
			// Paneldeki dış DNS sunucularına ulaşılamıyor: Corefile'dakine düş.
			return plugin.NextOrFailure(f.Name(), f.Next, ctx, w, r)
		}
		return dns.RcodeServerFailure, err
	}
	if !state.Match(ret) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeFormatError)
		w.WriteMsg(m)
		return 0, nil
	}
	w.WriteMsg(ret)
	return 0, nil
}

var errAllDown = errors.New("adforward: DNS sunucularına ulaşılamıyor")

// exchange sorguyu sırayla sağlıklı sunuculara gönderir; hepsi düşükse
// yine de sırayla dener.
func (f *Forwarder) exchange(ctx context.Context, state request.Request, ps []*proxy.Proxy) (*dns.Msg, error) {
	order := make([]*proxy.Proxy, 0, len(ps))
	var down []*proxy.Proxy
	for _, p := range ps {
		if p.Down(forwardMaxFails) {
			down = append(down, p)
		} else {
			order = append(order, p)
		}
	}
	order = append(order, down...)
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	err := errAllDown
	for _, p := range order {
		if ctx.Err() != nil {
			break
		}
		opts := proxy.Options{PreferUDP: true, HCRecursionDesired: true}
		var ret *dns.Msg
		for {
			ret, _, _, err = p.Connect(ctx, state, opts)
			if errors.Is(err, proxy.ErrCachedClosed) {
				continue
			}
			if err == nil && ret.Truncated && !opts.ForceTCP {
				opts.ForceTCP = true
				continue
			}
			break
		}
		if err == nil {
			return ret, nil
		}
		if errors.Is(err, proxy.ErrInvalidRequest) {
			return nil, err
		}
		p.Healthcheck()
	}
	return nil, err
}

// proxiesFor servers için proxy'leri döner. Snapshot değiştiyse artık
// kullanılmayan proxy'ler durdurulur.
func (f *Forwarder) proxiesFor(snap *engine.Snapshot, servers []string) []*proxy.Proxy {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.snap != snap {
		f.reconcile(snap)
	}
	out := make([]*proxy.Proxy, 0, len(servers))
	for _, s := range servers {
		if p := f.proxies[s]; p != nil {
			out = append(out, p)
		}
	}
	return out
}

// reconcile proxy kümesini snapshot'taki sunuculara getirir (f.mu tutulurken).
func (f *Forwarder) reconcile(snap *engine.Snapshot) {
	want := map[string]bool{}
	for _, s := range snap.Upstreams {
		want[s] = true
	}
	for _, srv := range snap.Forwarders {
		for _, s := range srv {
			want[s] = true
		}
	}
	if f.proxies == nil {
		f.proxies = map[string]*proxy.Proxy{}
	}
	for addr, p := range f.proxies {
		if !want[addr] {
			p.Stop()
			delete(f.proxies, addr)
		}
	}
	for addr := range want {
		if f.proxies[addr] == nil {
			p := proxy.NewProxy(forwardPluginName, addr, transport.DNS)
			p.SetReadTimeout(2 * time.Second)
			// Başarısızlıktan sonra sağlık denetimi 1 sn arayla, sunucu cevap verene kadar sürer.
			p.Start(time.Second)
			f.proxies[addr] = p
		}
	}
	f.snap = snap
}

// run sunucuların sağlığını düzenli olarak denetler: sorgu gelmeyen
// yönlendirmelerin de düşük olduğu raporda görünür.
func (f *Forwarder) run(ctx context.Context) {
	t := time.NewTicker(f.HealthInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		snap := f.Store.Load()
		if snap == nil {
			continue
		}
		f.mu.Lock()
		if f.snap != snap {
			f.reconcile(snap)
		}
		ps := make([]*proxy.Proxy, 0, len(f.proxies))
		for _, p := range f.proxies {
			ps = append(ps, p)
		}
		f.mu.Unlock()
		for _, p := range ps {
			p.Healthcheck()
		}
	}
}

func (f *Forwarder) stopAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for addr, p := range f.proxies {
		p.Stop()
		delete(f.proxies, addr)
	}
	f.snap = nil
}

// Health paneldeki yönlendirme ve dış DNS sunucularının durumudur (düğüm
// raporu için). Domain, dış DNS sunucuları için boştur.
func (f *Forwarder) Health() []nodestatus.DNSServer {
	snap := f.Store.Load()
	if snap == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.snap != snap {
		f.reconcile(snap)
	}
	var out []nodestatus.DNSServer
	add := func(dom, addr string) {
		st := nodestatus.DNSServer{Domain: dom, Addr: addr}
		if p := f.proxies[addr]; p != nil {
			st.Down = p.Down(forwardMaxFails)
		}
		out = append(out, st)
	}
	for _, d := range slices.Sorted(maps.Keys(snap.Forwarders)) {
		for _, a := range snap.Forwarders[d] {
			add(d, a)
		}
	}
	for _, a := range snap.Upstreams {
		add("", a)
	}
	return out
}
