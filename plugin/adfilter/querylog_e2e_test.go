package adfilter

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	coretest "github.com/coredns/coredns/test"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/apiserver"
	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testch"
	"github.com/a1is3n/adfilter/internal/testdb"
)

// TestE2EQueryLog: CoreDNS (api modu, log_url) → ClickHouse → API log araması.
func TestE2EQueryLog(t *testing.T) {
	ch := testch.Get(t)
	testch.Lock(t) // API'nin bakım döngüsü tablo TTL'lerini ayarlara göre değiştirir
	ctx := context.Background()
	app, err := apiserver.Start(ctx, &apiserver.Config{
		Listen: "127.0.0.1:0", NodeListen: "127.0.0.1:0", DataDir: t.TempDir(),
		TLS: apiserver.TLSConfig{DevSelfSigned: true}, DatabaseURL: testdb.NewURL(t),
		Admins:           []api.AdminToken{{Name: "ahmet", Token: "test-admin-token-0123456789abcdef"}},
		ChangesRetention: time.Hour, StreamKeepalive: time.Second,
		ClickHouse: apiserver.ClickHouseConfig{URL: ch.URL, User: "adfilter_api", Password: ch.APIPassword,
			CAFile: ch.CAFile, Timeout: 10 * time.Second, RetentionCheck: time.Hour},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	if _, err := app.LogDB.Migrate(ctx); err != nil { // arka plandaki kurulumu beklemeden
		t.Fatal(err)
	}
	st := app.Store
	sys := store.Actor{Name: "test"}
	cat, _ := st.CreateCategory(ctx, sys, "social", "", false)
	sha, n, _ := app.Blobs.Put([]string{"social.example"})
	st.SetCategoryList(ctx, sys, cat.ID, sha, n)
	pol, _ := st.CreatePolicy(ctx, sys, store.PolicyInput{Name: "Kısıtlı", BlockedCategories: []string{"social"}})
	// Çok seçicili kural: eşleşen seçici loga yazılır.
	rule, err := st.CreateRule(ctx, sys, store.RuleInput{PolicyID: pol.ID, Selectors: []store.RuleSelectorInput{
		{Type: "group", Selector: "IT"}, {Type: "ip", Selector: "127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	le, err := st.CreateListEntry(ctx, sys, store.ListEntryInput{Kind: store.ListBlock, Domain: "liste.example"})
	if err != nil {
		t.Fatal(err)
	}
	_, token, _ := st.CreateNodeToken(ctx, sys, "dns1")

	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content+"\n"), 0o600)
		return p
	}
	node := testch.UniqueNode("e2e")
	up := startUpstream(t)
	before := testutil.ToFloat64(logMetrics.Sent)
	inst, udp, _, err := coretest.CoreDNSServerAndPorts(fmt.Sprintf(`.:0 {
	bind 127.0.0.1
	adfilter {
		api %s
		token_file %s
		ca_file %s
		state_dir %s
		node_name %s
		on_unavailable fail_closed
		log_url %s
		log_password_file %s
		log_ca_file %s
		log_flush 100ms
	}
	cache 300
	forward . %s
}`, app.NodeAddr, write("token", token), app.CertFile, filepath.Join(dir, "state"), node, ch.URL,
		write("chpw", ch.NodePassword), ch.CAFile, up.addr))
	if err != nil {
		t.Fatalf("CoreDNS başlatılamadı: %v", err)
	}
	defer inst.Stop()
	for _, name := range []string{"img.social.example", "www.example.org", "x.liste.example"} {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeA)
		if _, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(m, udp); err != nil {
			t.Fatal(err)
		}
	}

	var rows []logdb.Row
	waitFor(t, "loglar ClickHouse'ta", func() bool {
		rows, _, err = app.LogDB.Search(ctx, logdb.Query{Node: node, From: time.Now().Add(-time.Minute),
			To: time.Now().Add(time.Minute), Limit: 10})
		return err == nil && len(rows) == 3
	})
	got := map[string]logdb.Row{}
	for _, r := range rows {
		got[r.QName] = r
	}
	b, a := got["img.social.example"], got["www.example.org"]
	if b.Action != "block" || b.Category != "social" || b.RuleID != rule.ID || b.Selector != "ip:127.0.0.1" || b.PolicyID != pol.ID || b.Reason != "network" ||
		b.ClientIP != "127.0.0.1" || b.RCode != "NXDOMAIN" || b.Matched != "social.example" ||
		b.Proto != "udp" || b.SrcPort == 0 || !slices.Equal(b.Categories, []string{"social"}) {
		t.Errorf("engellenen: %+v", b)
	}
	if a.Action != "allow" || a.RCode != "NOERROR" || a.QType != "A" || a.ListEntry != 0 {
		t.Errorf("izin verilen: %+v", a)
	}
	if l := got["x.liste.example"]; l.Action != "block" || l.MatchKind != "blacklist" || l.ListEntry != le.ID || l.Matched != "liste.example" {
		t.Errorf("merkezi liste girdisi: %+v", l)
	}
	// Sayaç insert döndükten sonra artar; satırlar ondan önce görünebilir.
	waitFor(t, "coredns_adfilter_log_sent_total artmalı", func() bool { return testutil.ToFloat64(logMetrics.Sent)-before >= 3 })
	if slices.ContainsFunc(rows, func(r logdb.Row) bool { return r.Node != node }) {
		t.Error("düğüm adı")
	}
}
