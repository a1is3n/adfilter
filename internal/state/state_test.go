package state

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
)

func TestBuildSharedHosts(t *testing.T) {
	in := Input{Settings: Settings{DefaultPolicy: 1, SharedHosts: []string{"10.0.5.20", " 10.0.6.0/28"}},
		Policies: []filter.Policy{{ID: 1, Name: "v"}}}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Rules.Shared(netip.MustParseAddr("10.0.6.7")) || snap.Rules.Shared(netip.MustParseAddr("10.0.5.21")) {
		t.Error("çok kullanıcılı adresler derlenmedi")
	}
	in.Settings.SharedHosts = []string{"10.0.5.300", "x/24"}
	if _, err := Build(in); err == nil || !strings.Contains(err.Error(), "çok kullanıcılı") {
		t.Errorf("geçersiz adres kabul edildi: %v", err)
	}
}

func TestForwarderValidation(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.1": "10.0.0.1:53", "10.0.0.1:5353": "10.0.0.1:5353",
		"::1": "[::1]:53", "[fd00::1]:53": "[fd00::1]:53", "::ffff:10.0.0.1": "10.0.0.1:53"} {
		if got, err := NormalizeServer(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "dns.example", "10.0.0.1:0", "10.0.0.1:99999", "fe80::1%eth0"} {
		if _, err := NormalizeServer(bad); err == nil {
			t.Errorf("%q reddedilmeli", bad)
		}
	}
	if _, err := NormalizeServers([]string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}); err == nil {
		t.Error("5 sunucu reddedilmeli")
	}
	for _, ok := range []string{"ortak.example", "Corp.Example.", "168.192.in-addr.arpa", "a.b.c"} {
		if _, err := NormalizeForwardDomain(ok); err != nil {
			t.Errorf("%s kabul edilmeli: %v", ok, err)
		}
	}
	for _, bad := range []string{".", "", "com", "local", "com.tr", "co.uk", "in-addr.arpa", "a..b", "10.0.0.1 x.com"} {
		if _, err := NormalizeForwardDomain(bad); err == nil {
			t.Errorf("%q reddedilmeli", bad)
		}
	}
}

func TestBuildForwarders(t *testing.T) {
	in := Input{Settings: Settings{DefaultPolicy: 1, Upstreams: []string{"9.9.9.9"},
		Forwarders: []Forwarder{{Domain: "ortak.example", Servers: []string{"10.50.0.10"}},
			{Domain: "x.ortak.example", Servers: []string{"10.50.0.20:5353"}}}},
		Policies: []filter.Policy{{ID: 1, Name: "v"}}}
	snap, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(snap.Upstreams, []string{"9.9.9.9:53"}) {
		t.Errorf("upstreams %v", snap.Upstreams)
	}
	for q, want := range map[string]string{"ortak.example": "10.50.0.10:53", "a.ortak.example": "10.50.0.10:53",
		"y.x.ortak.example": "10.50.0.20:5353", "ortak.com": ""} {
		_, srv, ok := snap.Forward(q)
		if got := strings.Join(srv, ","); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v", q, got, ok)
		}
	}
	r := snap.Decide(netip.MustParseAddr("10.0.0.1"), "a.ortak.example", time.Now())
	if r.Exempt || r.Matched != "ortak.example" || r.Verdict.Kind != filter.MatchForwarded || !strings.Contains(r.Explanation(), "ortak.example → 10.50.0.10:53") {
		t.Errorf("karar: %+v %s", r, r.Explanation())
	}
	in.Settings.Forwarders = []Forwarder{{Domain: "com", Servers: []string{"10.0.0.1"}}}
	if _, err := Build(in); err == nil {
		t.Error("TLD yönlendirmesi derlenmemeli")
	}
}

func TestBuildPartialSkipsInvalidRecords(t *testing.T) {
	now := time.Now()
	in := Input{Settings: Settings{DefaultPolicy: 1},
		Policies: []filter.Policy{{ID: 1, Name: "v"}, {ID: 2, Name: "k"}},
		Rules: []policy.Rule{
			{ID: 10, Selectors: []policy.Selector{{Type: policy.SelectorGroup, Value: "IT"}}, PolicyID: 2, Enabled: true},
			{ID: 11, Selectors: []policy.Selector{{Type: policy.SelectorGroup, Value: "Muhasebe"}}, PolicyID: 9, Enabled: true},     // politika yok
			{ID: 12, Selectors: []policy.Selector{{Type: policy.SelectorSubnet, Value: "10.0.0.0/99"}}, PolicyID: 2, Enabled: true}, // geçersiz seçici
		},
		Sessions: []policy.Session{
			{IP: netip.MustParseAddr("10.0.0.5"), Username: "ahmet", Groups: []policy.Group{{Name: "IT"}}, LastSeen: now, ExpiresAt: now.Add(time.Hour)},
			{IP: netip.MustParseAddr("10.0.0.6"), Username: "@misafir", LastSeen: now, ExpiresAt: now.Add(time.Hour)}, // ad boşalır
			{IP: netip.MustParseAddr("10.0.0.7"), Username: "veli", UserSID: "bozuk", LastSeen: now, ExpiresAt: now.Add(time.Hour)},
		}}
	snap, skipped, err := BuildPartial(in)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, s := range skipped {
		got = append(got, s.Kind+":"+s.Key)
	}
	slices.Sort(got)
	if want := []string{"rule:11", "rule:12", "session:10.0.0.6", "session:10.0.0.7"}; !slices.Equal(got, want) {
		t.Fatalf("atlananlar %v, beklenen %v (%v)", got, want, skipped)
	}
	if _, ok := snap.Sessions[netip.MustParseAddr("10.0.0.5")]; !ok || len(snap.Sessions) != 1 {
		t.Errorf("geçerli oturum kalmalı: %v", snap.Sessions)
	}
	if d := policy.Resolve(netip.MustParseAddr("10.0.0.5"), snap.Sessions[netip.MustParseAddr("10.0.0.5")], snap.Rules, now); d.PolicyID != 2 {
		t.Errorf("geçerli kural uygulanmalı: %+v", d)
	}
	for _, s := range skipped {
		if !strings.Contains(s.Error(), s.Key) {
			t.Errorf("hata metni kaydı göstermeli: %q", s.Error())
		}
	}
	// Katı Build (yazma doğrulaması, statik YAML) aynı girdiyi reddeder.
	if _, err := Build(in); err == nil || !strings.Contains(err.Error(), "kural 11") || !strings.Contains(err.Error(), "oturum 10.0.0.6") {
		t.Errorf("Build atlanan kayıtları hata saymalı: %v", err)
	}
	// Yapısal hata (varsayılan politika yok) her ikisinde de ölümcül.
	in.Settings.DefaultPolicy = 7
	if _, _, err := BuildPartial(in); err == nil || !strings.Contains(err.Error(), "varsayılan politika") {
		t.Errorf("yapısal hata ölümcül olmalı: %v", err)
	}
}
