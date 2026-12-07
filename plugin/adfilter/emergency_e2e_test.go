package adfilter

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	coretest "github.com/coredns/coredns/test"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/apiserver"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testdb"
)

func gauge(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	var m dto.Metric
	if err := g.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}

const emergencyYAML = `
default_policy: 1
exempt: {domains: [example.internal, in-addr.arpa]}
policies:
  - {id: 1, name: Acil, blocked_categories: [doh-bypass], blacklist: [acil.example]}
`

// TestE2EEmergencyMode: API'ye ulaşılamıyor ve diskte snapshot yokken düğüm
// acil durum yapılandırmasıyla açılır; API gelince normal moda döner.
func TestE2EEmergencyMode(t *testing.T) {
	ctx := context.Background()
	cfg := &apiserver.Config{
		Listen: "127.0.0.1:0", NodeListen: "127.0.0.1:0", DataDir: t.TempDir(),
		TLS: apiserver.TLSConfig{DevSelfSigned: true}, DatabaseURL: testdb.NewURL(t),
		Admins:           []api.AdminToken{{Name: "ahmet", Token: "test-admin-token-0123456789abcdef"}},
		ChangesRetention: time.Hour, StreamKeepalive: time.Second,
	}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	app, err := apiserver.Start(ctx, cfg, discard)
	if err != nil {
		t.Fatal(err)
	}
	sys := store.Actor{Name: "test"}
	cat, _ := app.Store.CreateCategory(ctx, sys, "social", "", false)
	sha, n, _ := app.Blobs.Put([]string{"social.example"})
	app.Store.SetCategoryList(ctx, sys, cat.ID, sha, n)
	pol, _ := app.Store.CreatePolicy(ctx, sys, store.PolicyInput{Name: "Kısıtlı", BlockedCategories: []string{"social"}})
	if _, err := app.Store.CreateRule(ctx, sys, store.RuleInput{Type: "ip", Selector: "127.0.0.1", PolicyID: pol.ID}); err != nil {
		t.Fatal(err)
	}
	_, token, _ := app.Store.CreateNodeToken(ctx, sys, "dns1")
	nodeAddr, certFile := app.NodeAddr.String(), app.CertFile
	app.Close() // API'ye ulaşılamıyor

	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(tokenFile, []byte(token), 0o600)
	emFile := filepath.Join(dir, "emergency.yaml")
	os.WriteFile(emFile, []byte(emergencyYAML), 0o644)
	up := startUpstream(t)
	corefile := func(emergency, mode string) string {
		return fmt.Sprintf(`.:0 {
	bind 127.0.0.1
	adfilter {
		api %s
		token_file %s
		ca_file %s
		state_dir %s
		startup_timeout 1s
		on_unavailable %s
		emergency_config %s
	}
	cache 300
	forward . %s
}`, nodeAddr, tokenFile, certFile, filepath.Join(dir, "state-"+mode), mode, emergency, up.addr)
	}
	ask := func(addr, name string) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeA)
		r, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(m, addr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return r
	}
	blocked := func(r *dns.Msg) bool { return r.Rcode == dns.RcodeNameError }

	// fail_closed: açılmaz
	if _, _, _, err := coretest.CoreDNSServerAndPorts(corefile(emFile, "fail_closed")); err == nil ||
		!strings.Contains(err.Error(), "fail_closed") {
		t.Fatalf("fail_closed açılmamalı: %v", err)
	}
	// Bozuk acil durum yapılandırması: API'ye bakılmadan hemen reddedilir
	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("default_policy: 9\n"), 0o644)
	if _, _, _, err := coretest.CoreDNSServerAndPorts(corefile(bad, "fail_open")); err == nil ||
		!strings.Contains(err.Error(), "acil durum yapılandırması") {
		t.Fatalf("bozuk acil durum yapılandırması reddedilmeli: %v", err)
	}

	// fail_open: acil durum yapılandırmasıyla açılır
	inst, udp, _, err := coretest.CoreDNSServerAndPorts(corefile(emFile, "fail_open"))
	if err != nil {
		t.Fatalf("fail_open açılmalı: %v", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			inst.Stop()
		}
	}()
	if gauge(t, emergencyMode) != 1 || gauge(t, controlPlaneConnected) != 0 {
		t.Fatal("acil durum metriği 1 olmalı")
	}
	if !blocked(ask(udp, "acil.example")) || !blocked(ask(udp, "dns.google")) {
		t.Fatal("acil durum politikası uygulanmalı")
	}
	if !answered(ask(udp, "img.social.example")) {
		t.Fatal("acil durum politikası API politikasını bilmez")
	}

	// API geri gelir (aynı adres, aynı veritabanı ve sertifika): normal moda dönülür
	cfg.NodeListen = nodeAddr
	app2, err := apiserver.Start(ctx, cfg, discard)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for !blocked(ask(udp, "img.social.example")) {
		if time.Now().After(deadline) {
			t.Fatal("API gelince gerçek politika uygulanmalı")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !answered(ask(udp, "acil.example")) {
		t.Fatal("acil durum politikası artık uygulanmamalı")
	}
	if gauge(t, emergencyMode) != 0 || gauge(t, controlPlaneConnected) != 1 || gauge(t, snapshotVersion) < 1 {
		t.Fatalf("metrikler: emergency=%v connected=%v version=%v",
			gauge(t, emergencyMode), gauge(t, controlPlaneConnected), gauge(t, snapshotVersion))
	}

	// Kalıcı snapshot bozulursa acil durum yapılandırmasının "cached"
	// kategorileri diskteki son listeleri kullanır; olmayanlar eksik sayılır.
	stateDir := filepath.Join(dir, "state-fail_open")
	waitFor(t, "liste dizini", func() bool {
		_, err := os.Stat(filepath.Join(stateDir, "lists", "index.json"))
		return err == nil
	})
	inst.Stop()
	stopped = true
	app2.Close()
	os.WriteFile(filepath.Join(stateDir, "state.json"), []byte("bozuk"), 0o600)
	cachedFile := filepath.Join(dir, "cached.yaml")
	os.WriteFile(cachedFile, []byte(emergencyCachedYAML), 0o644)
	inst2, udp2, _, err := coretest.CoreDNSServerAndPorts(corefile(cachedFile, "fail_open"))
	if err != nil {
		t.Fatalf("diskteki listelerle açılmalı: %v", err)
	}
	defer inst2.Stop()
	if gauge(t, emergencyMode) != 1 || gauge(t, categoryListsMissing) != 1 {
		t.Fatalf("metrikler: emergency=%v missing=%v", gauge(t, emergencyMode), gauge(t, categoryListsMissing))
	}
	if !blocked(ask(udp2, "img.social.example")) || !blocked(ask(udp2, "dns.google")) {
		t.Fatal("diskteki social listesi ve doh-bypass engellenmeli")
	}
	if !answered(ask(udp2, "acil.example")) {
		t.Fatal("listede olmayan ad cevaplanmalı")
	}
}

const emergencyCachedYAML = `
default_policy: 1
exempt: {domains: [example.internal, in-addr.arpa]}
categories:
  - {name: social, cached: true}
  - {name: yok, cached: true}
policies:
  - {id: 1, name: Acil, blocked_categories: [doh-bypass, social, yok]}
`
