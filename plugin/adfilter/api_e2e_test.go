package adfilter

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	coretest "github.com/coredns/coredns/test"
	"github.com/miekg/dns"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/apiserver"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testdb"
)

// TestE2EAPIMode: CoreDNS (adfilter api modu) ↔ adfilter-api ↔ PostgreSQL.
func TestE2EAPIMode(t *testing.T) {
	ctx := context.Background()
	app, err := apiserver.Start(ctx, &apiserver.Config{
		Listen: "127.0.0.1:0", NodeListen: "127.0.0.1:0", DataDir: t.TempDir(),
		TLS: apiserver.TLSConfig{DevSelfSigned: true}, DatabaseURL: testdb.NewURL(t),
		Admins:           []api.AdminToken{{Name: "ahmet", Token: "test-admin-token-0123456789abcdef"}},
		ChangesRetention: time.Hour, StreamKeepalive: time.Second,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			app.Close()
		}
	})
	st := app.Store
	sys := store.Actor{Name: "test"}

	cat, _ := st.CreateCategory(ctx, sys, "social", "", false)
	sha, n, _ := app.Blobs.Put([]string{"social.example"})
	st.SetCategoryList(ctx, sys, cat.ID, sha, n)
	pol, err := st.CreatePolicy(ctx, sys, store.PolicyInput{Name: "Kısıtlı", BlockedCategories: []string{"social"}})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := st.CreateRule(ctx, sys, store.RuleInput{Type: "ip", Selector: "127.0.0.1", PolicyID: pol.ID})
	if err != nil {
		t.Fatal(err)
	}
	_, token, _ := st.CreateNodeToken(ctx, sys, "dns1")
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(tokenFile, []byte(token+"\n"), 0o600)
	stateDir := filepath.Join(dir, "state")

	up := startUpstream(t)
	corefile := func(stateDir string, timeout string) string {
		return fmt.Sprintf(`.:0 {
	bind 127.0.0.1
	adfilter {
		api %s
		token_file %s
		ca_file %s
		state_dir %s
		node_name e2e
		startup_timeout %s
		on_unavailable fail_closed
	}
	cache 300
	adforward
	forward . %s
}`, app.NodeAddr, tokenFile, app.CertFile, stateDir, timeout, up.addr)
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
	wait := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("zaman aşımı: %s", what)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	inst, udp, _, err := coretest.CoreDNSServerAndPorts(corefile(stateDir, "10s"))
	if err != nil {
		t.Fatalf("CoreDNS başlatılamadı: %v", err)
	}
	if !blocked(ask(udp, "img.social.example")) {
		t.Fatal("API'den gelen politika ile engellenmeli")
	}
	if !answered(ask(udp, "www.example.org")) {
		t.Fatal("izinli domain çözülmeli")
	}

	// Kural değişikliği DNS'e yansır (LISTEN/NOTIFY → gRPC delta)
	if _, err := st.UpdateRule(ctx, sys, rule.ID, store.RuleInput{Type: "ip", Selector: "127.0.0.1", PolicyID: 1}, 0); err != nil {
		t.Fatal(err)
	}
	wait("serbest politika", func() bool { return answered(ask(udp, "img.social.example")) })
	st.UpdateRule(ctx, sys, rule.ID, store.RuleInput{Type: "ip", Selector: "127.0.0.1", PolicyID: pol.ID}, 0)
	wait("kısıtlı politika", func() bool { return blocked(ask(udp, "img.social.example")) })
	// Paneldeki koşullu yönlendirme yeniden başlatmadan uygulanır; filtre
	// yönlendirilen domainde atlanır.
	partner, _ := fakeDNS(t, "10.9.9.9")
	cur, _ := st.GetSettings(ctx)
	set := cur.Settings
	set.Forwarders = []state.Forwarder{{Domain: "social.example", Servers: []string{partner}}}
	if _, err := st.UpdateSettings(ctx, sys, set, 0); err != nil {
		t.Fatal(err)
	}
	wait("koşullu yönlendirme", func() bool {
		r := ask(udp, "yeni.social.example") // önbellekte olmayan ad (cache 300 sn)
		return len(r.Answer) == 1 && r.Answer[0].(*dns.A).A.String() == "10.9.9.9"
	})
	set.Forwarders = nil
	st.UpdateSettings(ctx, sys, set, 0)
	wait("yönlendirme kaldırıldı", func() bool { return blocked(ask(udp, "yeni.social.example")) })
	// Merkezi liste: "tüm politikalar" girdisi yeniden başlatmadan uygulanır,
	// silinince kalkar.
	le, err := st.CreateListEntry(ctx, sys, store.ListEntryInput{Kind: store.ListBlock, Domain: "merkez.example"})
	if err != nil {
		t.Fatal(err)
	}
	wait("merkezi kara liste", func() bool { return blocked(ask(udp, "a.merkez.example")) })
	if _, err := st.DeleteListEntry(ctx, sys, le.ID); err != nil {
		t.Fatal(err)
	}
	wait("merkezi girdi silindi", func() bool { return answered(ask(udp, "b.merkez.example")) })
	wait("snapshot diske yazılmalı", func() bool {
		_, err := os.Stat(filepath.Join(stateDir, "state.json"))
		return err == nil
	})

	// Kullanıcı kuralı IP kuralından önce gelir: ahmet'nin politikası yalnızca
	// ahmet.example'ı engeller. Oturumun TTL'i (15 dk) 3 sn sonra doluyor.
	aliPol, _ := st.CreatePolicy(ctx, sys, store.PolicyInput{Name: "Ahmet"})
	if _, err := st.CreateListEntry(ctx, sys, store.ListEntryInput{Kind: store.ListBlock, Domain: "ahmet.example",
		Scope: store.ScopePolicies, PolicyIDs: []uint32{aliPol.ID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRule(ctx, sys, store.RuleInput{Type: "user", Selector: "ahmet", PolicyID: aliPol.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertSession(ctx, policy.Session{IP: netip.MustParseAddr("127.0.0.1"), Username: "ahmet",
		LastSeen: time.Now().Add(-15*time.Minute + 3*time.Second)}, "heartbeat"); err != nil {
		t.Fatal(err)
	}
	wait("kullanıcı oturumu", func() bool { return blocked(ask(udp, "ahmet.example")) })

	// API düşerse son snapshot ile devam; heartbeat'ler düğüme ulaşmadığı
	// için oturum TTL'den sonra da korunur (session_hold).
	app.Close()
	closed = true
	time.Sleep(4 * time.Second)
	if !blocked(ask(udp, "ahmet.example")) || !answered(ask(udp, "img.social.example")) || !answered(ask(udp, "www.example.org")) {
		t.Fatal("API kapalıyken son snapshot ve korunan oturumla çalışmaya devam etmeli")
	}
	inst.Stop()

	// API kapalıyken yeniden başlatma: diskteki snapshot ile açılır
	inst2, udp2, _, err := coretest.CoreDNSServerAndPorts(corefile(stateDir, "2s"))
	if err != nil {
		t.Fatalf("diskteki snapshot ile başlamalıydı: %v", err)
	}
	defer inst2.Stop()
	if !blocked(ask(udp2, "ahmet.example")) || !answered(ask(udp2, "img.social.example")) {
		t.Fatal("diskteki snapshot ve korunan oturum uygulanmalı")
	}

	// API kapalı ve diskte snapshot yoksa başlatma hata verir (filtresiz çalışmaz)
	_, _, _, err = coretest.CoreDNSServerAndPorts(corefile(filepath.Join(dir, "bos"), "1s"))
	if err == nil || !strings.Contains(err.Error(), "durum alınamadı") {
		t.Fatalf("durum yokken başlatma reddedilmeli: %v", err)
	}
}
