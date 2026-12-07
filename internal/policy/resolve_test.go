package policy

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC) // Perşembe 10:00

func sess(user string, groups ...string) *Session {
	s := &Session{Username: user, LastSeen: now, ExpiresAt: now.Add(15 * time.Minute)}
	for _, g := range groups {
		s.Groups = append(s.Groups, Group{Name: g})
	}
	return s
}

func r(id uint32, t SelectorType, sel string, pol uint32, prio int) Rule {
	return Rule{ID: id, SelectorType: t, Selector: sel, PolicyID: pol, Priority: prio, Enabled: true}
}

func locked(rule Rule) Rule { rule.Locked = true; return rule }

func mustCompile(t *testing.T, rules ...Rule) *RuleSet {
	t.Helper()
	rs, errs := Compile(rules, Options{DefaultPolicyID: 1, Location: time.UTC})
	if len(errs) > 0 {
		t.Fatalf("beklenmeyen derleme hatası: %v", errs)
	}
	return rs
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestResolveOrder(t *testing.T) {
	rules := []Rule{
		r(10, SelectorSubnet, "10.0.0.0/8", 100, 50),
		r(11, SelectorSubnet, "10.1.0.0/16", 101, 50),
		r(12, SelectorIP, "10.1.2.3", 102, 50),
		locked(r(20, SelectorSubnet, "10.99.0.0/16", 200, 50)), // misafir VLAN
		locked(r(21, SelectorSubnet, "10.99.5.0/24", 201, 50)), // daha spesifik kilitli
		r(30, SelectorUser, "ahmet", 300, 50),
		r(40, SelectorGroup, "Muhasebe", 400, 20),
		r(41, SelectorGroup, "Tum-Personel", 401, 90),
		r(42, SelectorGroup, "IT", 402, 10),
	}
	rs := mustCompile(t, rules...)

	tests := []struct {
		name   string
		ip     string
		s      *Session
		policy uint32
		rule   uint32
		code   ReasonCode
		group  string
	}{
		{"oturum yok, ağ kuralı yok", "192.168.1.5", nil, 1, 0, ReasonDefault, ""},
		{"oturum yok, /8", "10.5.5.5", nil, 100, 10, ReasonNetwork, ""},
		{"oturum yok, /16 /8'i ezer", "10.1.9.9", nil, 101, 11, ReasonNetwork, ""},
		{"oturum yok, /32 en spesifik", "10.1.2.3", nil, 102, 12, ReasonNetwork, ""},
		{"kullanıcı kuralı ağ kuralını ezer", "10.1.2.3", sess("ahmet", "Muhasebe"), 300, 30, ReasonUser, ""},
		{"kullanıcı kuralı grup kuralını ezer", "10.5.5.5", sess("CORP\\Ahmet", "IT"), 300, 30, ReasonUser, ""},
		{"grup kuralı ağ kuralını ezer", "10.1.2.3", sess("veli", "Muhasebe"), 400, 40, ReasonGroup, "Muhasebe"},
		{"en yüksek öncelikli grup kazanır", "10.5.5.5", sess("veli", "Tum-Personel", "Muhasebe", "IT"), 402, 42, ReasonGroup, "IT"},
		{"grup sırası önemsiz", "10.5.5.5", sess("veli", "Muhasebe", "Tum-Personel"), 400, 40, ReasonGroup, "Muhasebe"},
		{"grup adı büyük/küçük harf duyarsız", "10.5.5.5", sess("veli", "muhasebe"), 400, 40, ReasonGroup, "muhasebe"},
		{"oturum var ama eşleşen kural yok -> ağ", "10.1.9.9", sess("veli", "Satis"), 101, 11, ReasonNetwork, ""},
		{"oturum var, hiçbir şey yok -> varsayılan", "172.16.0.1", sess("veli"), 1, 0, ReasonDefault, ""},
		{"kilitli subnet kullanıcıyı ezer", "10.99.1.1", sess("ahmet", "IT"), 200, 20, ReasonLockedNetwork, ""},
		{"kilitli: en spesifik prefix", "10.99.5.7", sess("ahmet"), 201, 21, ReasonLockedNetwork, ""},
		{"kilitli, oturumsuz", "10.99.1.1", nil, 200, 20, ReasonLockedNetwork, ""},
		{"IPv4-mapped IPv6 adres", "::ffff:10.1.2.3", nil, 102, 12, ReasonNetwork, ""},
		{"IPv4-mapped kilitli", "::ffff:10.99.5.7", sess("ahmet"), 201, 21, ReasonLockedNetwork, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := Resolve(ip(tc.ip), tc.s, rs, now)
			if d.PolicyID != tc.policy || d.RuleID != tc.rule || d.Code != tc.code || d.Group != tc.group {
				t.Fatalf("got policy=%d rule=%d code=%s group=%q; want policy=%d rule=%d code=%s group=%q (reason: %s)",
					d.PolicyID, d.RuleID, d.Code, d.Group, tc.policy, tc.rule, tc.code, tc.group, d.Reason)
			}
			if d.Reason == "" {
				t.Fatal("reason boş olmamalı")
			}
		})
	}
}

func TestResolveUsernameRecordedEvenWhenLocked(t *testing.T) {
	rs := mustCompile(t, locked(r(1, SelectorSubnet, "10.0.0.0/8", 5, 1)))
	d := Resolve(ip("10.0.0.1"), sess("ahmet"), rs, now)
	if d.Code != ReasonLockedNetwork || d.Username != "ahmet" {
		t.Fatalf("kilitli kuralda kullanıcı adı log için korunmalı: %+v", d)
	}
}

func TestResolveRadiusSessionSkipsUserRules(t *testing.T) {
	// Hotspot (RADIUS) kullanıcı adları AD ad alanından ayrıdır: aynı adlı bir
	// hotspot kaydı AD kullanıcısının kuralını almamalı; grup kuralı uygulanır.
	rs := mustCompile(t, r(30, SelectorUser, "ahmet", 300, 50), r(40, SelectorGroup, "radius:personel", 400, 50))
	ip := netip.MustParseAddr("10.99.0.7")
	s := sess("ahmet", "radius:personel")
	s.Source = SourceRadius
	d := Resolve(ip, s, rs, now)
	if d.PolicyID != 400 || d.Code != ReasonGroup {
		t.Fatalf("RADIUS oturumunda grup kuralı beklenirdi: %+v", d)
	}
	s.Source = ""
	if d := Resolve(ip, s, rs, now); d.PolicyID != 300 || d.Code != ReasonUser {
		t.Fatalf("AD oturumunda kullanıcı kuralı beklenirdi: %+v", d)
	}
}

func TestResolveExpiredSessionIgnored(t *testing.T) {
	rs := mustCompile(t, r(1, SelectorUser, "ahmet", 5, 1))
	s := sess("ahmet")
	s.ExpiresAt = now // tam sınırda: süresi dolmuş sayılır
	d := Resolve(ip("10.0.0.1"), s, rs, now)
	if d.Code != ReasonDefault || d.Username != "" {
		t.Fatalf("süresi dolmuş oturum yok sayılmalı: %+v", d)
	}
}

func TestResolveSessionForOtherIPIgnored(t *testing.T) {
	rs := mustCompile(t, r(1, SelectorUser, "ahmet", 5, 1))
	s := sess("ahmet")
	s.IP = ip("10.0.0.2")
	if d := Resolve(ip("10.0.0.1"), s, rs, now); d.Code != ReasonDefault {
		t.Fatalf("başka IP'ye ait oturum uygulanmamalı: %+v", d)
	}
	if d := Resolve(ip("10.0.0.2"), s, rs, now); d.Code != ReasonUser {
		t.Fatalf("aynı IP'deki oturum uygulanmalı: %+v", d)
	}
}

func TestResolveDisabledRulesIgnored(t *testing.T) {
	a := r(1, SelectorUser, "ahmet", 5, 1)
	a.Enabled = false
	b := locked(r(2, SelectorSubnet, "10.0.0.0/8", 6, 1))
	b.Enabled = false
	rs := mustCompile(t, a, b)
	if d := Resolve(ip("10.0.0.1"), sess("ahmet"), rs, now); d.Code != ReasonDefault {
		t.Fatalf("pasif kurallar uygulanmamalı: %+v", d)
	}
}

func TestResolvePriorityTieBreaksByID(t *testing.T) {
	rs := mustCompile(t,
		r(7, SelectorGroup, "B", 70, 5),
		r(3, SelectorGroup, "A", 30, 5),
	)
	if d := Resolve(ip("10.0.0.1"), sess("x", "B", "A"), rs, now); d.RuleID != 3 {
		t.Fatalf("eşit öncelikte küçük ID kazanmalı: %+v", d)
	}
}

func TestResolveSamePrefixPriority(t *testing.T) {
	rs := mustCompile(t,
		r(1, SelectorSubnet, "10.0.0.0/24", 10, 9),
		r(2, SelectorSubnet, "10.0.0.0/24", 20, 1),
	)
	if d := Resolve(ip("10.0.0.1"), nil, rs, now); d.RuleID != 2 {
		t.Fatalf("aynı prefix'te öncelik belirleyici olmalı: %+v", d)
	}
}

func TestResolveMultipleUserRulesPriority(t *testing.T) {
	rs := mustCompile(t,
		r(1, SelectorUser, "ahmet", 10, 9),
		r(2, SelectorUser, "ahmet@corp.local", 20, 1),
	)
	if d := Resolve(ip("10.0.0.1"), sess("AHMET"), rs, now); d.RuleID != 2 {
		t.Fatalf("got %+v", d)
	}
}

func TestResolveGroupSID(t *testing.T) {
	const muhSID = "S-1-5-21-1004336348-1177238915-682003330-1105"
	g := r(1, SelectorGroup, "Muhasebe-Eski-Ad", 10, 5)
	g.SID = muhSID
	byName := r(2, SelectorGroup, "Muhasebe", 20, 9)
	rs := mustCompile(t, g, byName)

	s := sess("veli")
	s.Groups = []Group{{SID: "s-1-5-21-1004336348-1177238915-682003330-1105", Name: "Muhasebe"}}
	d := Resolve(ip("10.0.0.1"), s, rs, now)
	if d.RuleID != 1 || d.Group != "Muhasebe" {
		t.Fatalf("SID eşleşmesi ad değişse de çalışmalı ve gösterimde güncel ad kullanılmalı: %+v", d)
	}

	// SID'li kural yalnızca SID ile eşleşir: aynı adlı ama farklı SID'li grup eşleşmez.
	s.Groups = []Group{{SID: "S-1-5-21-1-2-3-999", Name: "Muhasebe-Eski-Ad"}}
	if d := Resolve(ip("10.0.0.1"), s, rs, now); d.Code != ReasonDefault {
		t.Fatalf("SID'li kural adla eşleşmemeli: %+v", d)
	}

	// SID ve ad indeksinin ikisi de eşleşirse öncelik belirler.
	s.Groups = []Group{{SID: muhSID, Name: "Muhasebe"}}
	byName.Priority = 1
	rs = mustCompile(t, g, byName)
	if d := Resolve(ip("10.0.0.1"), s, rs, now); d.RuleID != 2 {
		t.Fatalf("daha öncelikli ad kuralı kazanmalı: %+v", d)
	}
}

func TestResolveUserSID(t *testing.T) {
	u := r(1, SelectorUser, "ahmet", 10, 1)
	u.SID = "S-1-5-21-1-2-3-1001"
	rs := mustCompile(t, u)
	s := sess("ahmet")
	if d := Resolve(ip("10.0.0.1"), s, rs, now); d.Code != ReasonDefault {
		t.Fatalf("SID'li kural SID'siz oturumla eşleşmemeli: %+v", d)
	}
	s.UserSID = "S-1-5-21-1-2-3-1001"
	if d := Resolve(ip("10.0.0.1"), s, rs, now); d.RuleID != 1 {
		t.Fatalf("got %+v", d)
	}
}

func TestDefaultLocationIstanbul(t *testing.T) {
	rs, _ := Compile(nil, Options{})
	if rs.Location().String() != DefaultTimezone {
		t.Fatalf("varsayılan saat dilimi %s olmalı, got %s", DefaultTimezone, rs.Location())
	}
	// 06:30 UTC = 09:30 İstanbul: 09:00-10:00 penceresi etkin olmalı.
	g := r(1, SelectorSubnet, "10.0.0.0/8", 10, 1)
	g.Schedule = &Schedule{Start: 540, End: 600}
	rs, _ = Compile([]Rule{g}, Options{})
	if d := Resolve(ip("10.0.0.1"), nil, rs, time.Date(2026, 10, 15, 6, 30, 0, 0, time.UTC)); d.RuleID != 1 {
		t.Fatalf("zamanlama İstanbul saatiyle değerlendirilmeli: %+v", d)
	}
}

func TestResolveIPv6(t *testing.T) {
	rs := mustCompile(t,
		r(1, SelectorSubnet, "2001:db8::/32", 10, 1),
		r(2, SelectorSubnet, "2001:db8:1::/48", 20, 1),
		r(3, SelectorSubnet, "0.0.0.0/0", 30, 1),
	)
	cases := map[string]uint32{"2001:db8:1::5": 2, "2001:db8:2::5": 1, "2001:dead::1": 0, "8.8.8.8": 3}
	for a, want := range cases {
		if d := Resolve(ip(a), nil, rs, now); d.RuleID != want {
			t.Errorf("%s: got rule %d want %d", a, d.RuleID, want)
		}
	}
}

func TestResolveScheduleFallsThrough(t *testing.T) {
	work := &Schedule{Days: []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday}, Start: 9 * 60, End: 18 * 60}
	night := &Schedule{Start: 22 * 60, End: 6 * 60}

	g := r(1, SelectorGroup, "Personel", 10, 1)
	g.Schedule = work
	n := locked(r(2, SelectorSubnet, "10.0.0.0/8", 20, 1))
	n.Schedule = night
	fallback := r(3, SelectorSubnet, "10.0.0.0/8", 30, 1)
	rs := mustCompile(t, g, n, fallback)

	at := func(day, h int) time.Time { return time.Date(2026, 10, day, h, 0, 0, 0, time.UTC) }
	cases := []struct {
		t    time.Time
		want uint32
	}{
		{at(15, 10), 1}, // Perşembe mesai: grup kuralı
		{at(15, 19), 3}, // mesai dışı: ağ kuralına düşer
		{at(17, 10), 3}, // Cumartesi: grup kuralı yok
		{at(15, 23), 2}, // gece: kilitli kural
		{at(16, 3), 2},  // gece yarısından sonra: kilitli kural
		{at(16, 7), 3},  // Cuma 07:00: ne gece ne mesai
	}
	for _, c := range cases {
		if d := Resolve(ip("10.1.1.1"), sess("x", "Personel"), rs, c.t); d.RuleID != c.want {
			t.Errorf("%s: got rule %d want %d (%s)", c.t, d.RuleID, c.want, d.Reason)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	rules := []Rule{
		r(1, SelectorIP, "10.0.0.0/8", 1, 1),   // ip tipinde CIDR
		r(2, SelectorSubnet, "10.0.0.1", 1, 1), // subnet tipinde çıplak IP
		r(3, SelectorSubnet, "garbage", 1, 1),
		r(4, SelectorUser, "  ", 1, 1),
		r(5, SelectorGroup, "", 1, 1),
		r(6, "mac", "aa:bb", 1, 1),
		r(7, SelectorUser, "ok", 9, 1),
		r(8, SelectorSubnet, "10.1.2.3/8", 8, 1), // maskelenmemiş subnet kabul edilir
	}
	bad := r(9, SelectorUser, "x", 1, 1)
	bad.Schedule = &Schedule{Start: 0, End: 2000}
	badSID := r(12, SelectorGroup, "g", 1, 1)
	badSID.SID = "S-1-x"
	netSID := r(13, SelectorSubnet, "10.0.0.0/8", 1, 1)
	netSID.SID = "S-1-5-21-1"
	rules = append(rules, bad,
		locked(r(10, SelectorUser, "ahmet", 1, 1)),
		locked(r(11, SelectorGroup, "IT", 1, 1)),
		badSID, netSID,
		r(14, SelectorIP, "fe80::1%eth0", 1, 1),
		r(15, SelectorSubnet, "::ffff:10.0.0.0/80", 1, 1),
	)

	rs, errs := Compile(rules, Options{DefaultPolicyID: 1, Location: time.UTC})
	got := map[uint32]bool{}
	for _, e := range errs {
		got[e.RuleID] = true
		if !strings.Contains(e.Error(), "kural") {
			t.Errorf("hata mesajı kural ID'si içermeli: %v", e)
		}
	}
	for _, id := range []uint32{1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15} {
		if !got[id] {
			t.Errorf("kural %d hata vermeliydi", id)
		}
	}
	if got[7] || got[8] {
		t.Errorf("geçerli kurallar hata vermemeli: %v", errs)
	}
	if d := Resolve(ip("10.200.0.1"), sess("ok"), rs, now); d.RuleID != 7 {
		t.Fatalf("geçerli kurallar hatalı kurallara rağmen çalışmalı: %+v", d)
	}
	if d := Resolve(ip("10.200.0.1"), nil, rs, now); d.RuleID != 8 {
		t.Fatalf("maskelenmiş subnet eşleşmeli: %+v", d)
	}
}

func TestCompileCopiesInput(t *testing.T) {
	rules := []Rule{r(1, SelectorUser, "ahmet", 10, 1)}
	rs := mustCompile(t, rules...)
	rules[0].PolicyID = 99
	if d := Resolve(ip("10.0.0.1"), sess("ahmet"), rs, now); d.PolicyID != 10 {
		t.Fatalf("RuleSet girdiden bağımsız olmalı: %+v", d)
	}
}

func TestNormalizeUser(t *testing.T) {
	for in, want := range map[string]string{
		"Ahmet": "ahmet", `CORP\Ahmet`: "ahmet", "ahmet@CORP.LOCAL": "ahmet", " ahmet ": "ahmet", "": "",
	} {
		if got := NormalizeUser(in); got != want {
			t.Errorf("NormalizeUser(%q)=%q want %q", in, got, want)
		}
	}
}

func BenchmarkResolve(b *testing.B) {
	var rules []Rule
	for i := 0; i < 200; i++ {
		rules = append(rules, r(uint32(i+1), SelectorSubnet, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String(), 10, i))
		rules = append(rules, r(uint32(i+1000), SelectorGroup, "grp"+string(rune('a'+i%26))+string(rune('a'+i/26)), 20, i))
	}
	rs, _ := Compile(rules, Options{DefaultPolicyID: 1, Location: time.UTC})
	s := sess("veli", "x", "y", "grpzz", "grpab")
	a := ip("10.150.3.4")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Resolve(a, s, rs, now)
	}
}

func TestMappedSelectorsAndSessionIP(t *testing.T) {
	rs := mustCompile(t,
		r(1, SelectorIP, "::ffff:10.0.0.5", 10, 1),
		r(2, SelectorSubnet, "::ffff:10.1.0.0/112", 20, 1),
		r(3, SelectorUser, "ahmet", 30, 1),
	)
	if d := Resolve(ip("10.0.0.5"), nil, rs, now); d.RuleID != 1 {
		t.Fatalf("mapped IP seçici IPv4 ile eşleşmeli: %+v", d)
	}
	if d := Resolve(ip("10.1.200.1"), nil, rs, now); d.RuleID != 2 {
		t.Fatalf("mapped subnet seçici IPv4 ile eşleşmeli: %+v", d)
	}
	s := sess("ahmet")
	s.IP = ip("::ffff:10.2.0.1")
	if d := Resolve(ip("10.2.0.1"), s, rs, now); d.RuleID != 3 {
		t.Fatalf("mapped oturum IP'si IPv4 sorguyla eşleşmeli: %+v", d)
	}
}

func TestValidSID(t *testing.T) {
	for s, want := range map[string]bool{
		"S-1-5-21-1004336348-1177238915-682003330-1105": true,
		"s-1-5-32-544": true,
		"S-1":          false,
		"S-1-5-":       false,
		"X-1-5-21":     false,
		"S-1-5-abc":    false,
	} {
		if ValidSID(s) != want {
			t.Errorf("ValidSID(%q) want %v", s, want)
		}
	}
}

func TestResolveSharedHost(t *testing.T) {
	rules := []Rule{
		r(10, SelectorSubnet, "10.0.5.0/24", 100, 50),
		r(30, SelectorUser, "ahmet", 300, 50),
		r(40, SelectorGroup, "Muhasebe", 400, 20),
	}
	rs, errs := Compile(rules, Options{DefaultPolicyID: 1, Location: time.UTC,
		Shared: []netip.Prefix{netip.MustParsePrefix("10.0.5.20/32"), netip.MustParsePrefix("::ffff:10.0.6.0/124")}})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	s := sess("ahmet", "Muhasebe")

	// Çok kullanıcılı IP: oturum yok sayılır, ağ kuralı uygulanır.
	d := Resolve(ip("10.0.5.20"), s, rs, now)
	if d.RuleID != 10 || d.Code != ReasonNetwork || !d.Shared || d.Username != "" {
		t.Fatalf("paylaşımlı IP: %+v", d)
	}
	if !strings.Contains(d.Reason, "çok kullanıcılı") {
		t.Errorf("açıklama: %q", d.Reason)
	}
	// Ağ kuralı yoksa varsayılan politika; IPv4-mapped prefix normalleştirilir.
	d = Resolve(ip("::ffff:10.0.6.3"), s, rs, now)
	if d.RuleID != 0 || d.Code != ReasonDefault || !d.Shared {
		t.Fatalf("paylaşımlı subnet: %+v", d)
	}
	// Aynı subnet'teki normal IP'de kullanıcı kuralı geçerli.
	d = Resolve(ip("10.0.5.21"), s, rs, now)
	if d.RuleID != 30 || d.Shared {
		t.Fatalf("normal IP: %+v", d)
	}
	if !rs.Shared(ip("10.0.6.15")) || rs.Shared(ip("10.0.6.16")) {
		t.Error("Shared sınırları")
	}
}

// Merkezdeki gibi bir kural kümesinin derlenmesi (snapshot başına bir kez).
func BenchmarkCompile(b *testing.B) {
	var rules []Rule
	for i := 0; i < 200; i++ {
		rules = append(rules, r(uint32(i+1), SelectorSubnet, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String(), 10, i))
		rules = append(rules, r(uint32(i+1000), SelectorGroup, "grp"+string(rune('a'+i%26))+string(rune('a'+i/26)), 20, i))
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Compile(rules, Options{DefaultPolicyID: 1, Location: time.UTC})
	}
}

func multi(id uint32, pol uint32, prio int, sels ...Selector) Rule {
	return Rule{ID: id, Selectors: sels, PolicyID: pol, Priority: prio, Enabled: true}
}

func sel(t SelectorType, v string) Selector { return Selector{Type: t, Value: v} }

// Çok seçicili kural, aynı alanlarla tek seçicili kurallar gibi davranır;
// karar hangi seçicinin eşleştiğini taşır.
func TestResolveMultiSelector(t *testing.T) {
	rs := mustCompile(t,
		multi(7, 300, 20, sel(SelectorGroup, "Destek"), sel(SelectorGroup, "Destek_Bilgi"), sel(SelectorSubnet, "10.0.5.0/24"), sel(SelectorUser, "zeynep")),
		r(11, SelectorGroup, "Muhasebe", 400, 10), // Destek'ten öncelikli
		r(12, SelectorSubnet, "10.80.0.0/16", 500, 50),
		r(13, SelectorIP, "10.0.5.7", 600, 90), // /32, Destek'in /24'ünden spesifik
	)
	tests := []struct {
		name     string
		ip       string
		s        *Session
		rule     uint32
		code     ReasonCode
		selector string
		group    string
	}{
		{"ikinci grup seçicisi", "10.1.1.1", sess("ayse", "Destek_Bilgi"), 7, ReasonGroup, "group:Destek_Bilgi", "Destek_Bilgi"},
		{"birinci grup seçicisi", "10.1.1.1", sess("ayse", "destek"), 7, ReasonGroup, "group:Destek", "destek"},
		{"öncelik kural düzeyinde", "10.1.1.1", sess("ayse", "Destek", "Muhasebe"), 11, ReasonGroup, "group:Muhasebe", "Muhasebe"},
		{"kullanıcı seçicisi grubu ezer", "10.1.1.1", sess("zeynep", "Muhasebe"), 7, ReasonUser, "user:zeynep", ""},
		{"subnet seçicisi", "10.0.5.9", nil, 7, ReasonNetwork, "subnet:10.0.5.0/24", ""},
		{"en spesifik prefix başka kuraldan", "10.0.5.7", nil, 13, ReasonNetwork, "ip:10.0.5.7", ""},
		{"daha geniş prefix", "10.80.99.1", nil, 12, ReasonNetwork, "subnet:10.80.0.0/16", ""},
		{"varsayılan", "192.168.0.1", nil, 0, ReasonDefault, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := Resolve(ip(tc.ip), tc.s, rs, now)
			if d.RuleID != tc.rule || d.Code != tc.code || d.Selector != tc.selector || d.Group != tc.group {
				t.Fatalf("%+v; beklenen kural %d %s %q grup %q", d, tc.rule, tc.code, tc.selector, tc.group)
			}
		})
	}
}

// Kilit yalnızca kuralın ağ seçicilerine uygulanır; aynı kuraldaki grup
// seçicisi grup adımında, önceliğine göre değerlendirilir.
func TestResolveLockedMixed(t *testing.T) {
	rs := mustCompile(t,
		locked(multi(20, 200, 50, sel(SelectorSubnet, "10.99.0.0/16"), sel(SelectorGroup, "Misafir"))),
		r(21, SelectorUser, "ahmet", 300, 1),
		r(22, SelectorGroup, "IT", 400, 10),
	)
	if d := Resolve(ip("10.99.1.1"), sess("ahmet"), rs, now); d.RuleID != 20 || d.Code != ReasonLockedNetwork || d.Selector != "subnet:10.99.0.0/16" {
		t.Errorf("kilitli subnet kullanıcıyı ezmeli: %+v", d)
	}
	if d := Resolve(ip("10.1.1.1"), sess("veli", "Misafir"), rs, now); d.RuleID != 20 || d.Code != ReasonGroup || d.Selector != "group:Misafir" {
		t.Errorf("grup seçicisi kilitsiz grup adımında: %+v", d)
	}
	if d := Resolve(ip("10.1.1.1"), sess("veli", "Misafir", "IT"), rs, now); d.RuleID != 22 {
		t.Errorf("grup seçicisi önceliğe tabi (IT 10 < Misafir 50): %+v", d)
	}
	if d := Resolve(ip("10.1.1.1"), sess("ahmet", "Misafir"), rs, now); d.RuleID != 21 {
		t.Errorf("kullanıcı kuralı grup seçicisini ezer: %+v", d)
	}
}

// Zamanlama kural düzeyindedir: dışında kalan kuralın hiçbir seçicisi eşleşmez.
func TestResolveScheduledMulti(t *testing.T) {
	sched := multi(30, 300, 1, sel(SelectorGroup, "Stajyer"), sel(SelectorSubnet, "10.5.0.0/16"))
	sched.Schedule = &Schedule{Start: 8 * 60, End: 9 * 60} // 08:00-09:00; şimdi 10:00
	rs := mustCompile(t, sched, r(31, SelectorSubnet, "10.0.0.0/8", 400, 50))
	if d := Resolve(ip("10.5.1.1"), sess("x", "Stajyer"), rs, now); d.RuleID != 31 {
		t.Errorf("zaman dışı kural atlanmalı: %+v", d)
	}
	if d := Resolve(ip("10.5.1.1"), sess("x", "Stajyer"), rs, now.Add(-90*time.Minute)); d.RuleID != 30 || d.Selector != "group:Stajyer" {
		t.Errorf("zaman içinde grup seçicisi: %+v", d)
	}
	if d := Resolve(ip("10.5.1.1"), nil, rs, now.Add(-90*time.Minute)); d.RuleID != 30 || d.Selector != "subnet:10.5.0.0/16" {
		t.Errorf("zaman içinde subnet seçicisi: %+v", d)
	}
}

func TestValidateMultiSelector(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1105"
	for name, rule := range map[string]Rule{
		"aynı grup iki kez":        multi(1, 1, 1, sel(SelectorGroup, "IT"), sel(SelectorGroup, " it ")),
		"aynı kullanıcı":           multi(1, 1, 1, sel(SelectorUser, "ahmet"), sel(SelectorUser, `CORP\Ahmet`)),
		"ip ve /32 aynı":           multi(1, 1, 1, sel(SelectorIP, "10.0.0.1"), sel(SelectorSubnet, "10.0.0.1/32")),
		"maskesiz subnet aynı":     multi(1, 1, 1, sel(SelectorSubnet, "10.1.0.0/16"), sel(SelectorSubnet, "10.1.2.3/16")),
		"aynı SID":                 multi(1, 1, 1, Selector{Type: SelectorGroup, Value: "IT", SID: sid}, Selector{Type: SelectorGroup, Value: "IT-eski", SID: sid}),
		"geçersiz ikinci seçici":   multi(1, 1, 1, sel(SelectorGroup, "IT"), sel(SelectorSubnet, "x")),
		"kilitli, ağ seçicisi yok": locked(multi(1, 1, 1, sel(SelectorGroup, "IT"), sel(SelectorUser, "ahmet"))),
	} {
		if err := ValidateRule(&rule); err == nil {
			t.Errorf("%s: hata bekleniyordu", name)
		}
	}
	tooMany := multi(1, 1, 1)
	for i := 0; i <= MaxSelectors; i++ {
		tooMany.Selectors = append(tooMany.Selectors, sel(SelectorGroup, "g"+strings.Repeat("x", i)))
	}
	if err := ValidateRule(&tooMany); err == nil || !strings.Contains(err.Error(), "en fazla") {
		t.Errorf("seçici sınırı: %v", err)
	}
	for name, rule := range map[string]Rule{
		"kullanıcı ve aynı adlı grup":  multi(1, 1, 1, sel(SelectorUser, "it"), sel(SelectorGroup, "it")),
		"aynı SID farklı tür":          multi(1, 1, 1, Selector{Type: SelectorUser, SID: sid}, Selector{Type: SelectorGroup, SID: sid}),
		"kilitli, ağ ve grup seçicisi": locked(multi(1, 1, 1, sel(SelectorGroup, "IT"), sel(SelectorIP, "10.0.0.1"))),
	} {
		if err := ValidateRule(&rule); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Compile, çağıranın seçici dilimini de kopyalar.
func TestCompileCopiesSelectors(t *testing.T) {
	rules := []Rule{multi(1, 10, 1, sel(SelectorUser, "ahmet"))}
	rs := mustCompile(t, rules...)
	rules[0].Selectors[0].Value = "veli"
	if d := Resolve(ip("10.0.0.1"), sess("ahmet"), rs, now); d.RuleID != 1 || d.Selector != "user:ahmet" {
		t.Fatalf("RuleSet seçicileri girdiden bağımsız olmalı: %+v", d)
	}
}

// BenchmarkResolve'un aynısı, seçiciler 4'erli kurallarda: sorgu yolu aynı
// sayıda indeks girdisi gezer.
func BenchmarkResolveMulti(b *testing.B) {
	var rules []Rule
	for i := 0; i < 200; i += 4 {
		var nets, groups []Selector
		for j := i; j < i+4; j++ {
			nets = append(nets, sel(SelectorSubnet, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(j), 0, 0}), 16).String()))
			groups = append(groups, sel(SelectorGroup, "grp"+string(rune('a'+j%26))+string(rune('a'+j/26))))
		}
		rules = append(rules, multi(uint32(i+1), 10, i, nets...), multi(uint32(i+1000), 20, i, groups...))
	}
	rs, errs := Compile(rules, Options{DefaultPolicyID: 1, Location: time.UTC})
	if len(errs) > 0 {
		b.Fatal(errs)
	}
	s := sess("veli", "x", "y", "grpzz", "grpab")
	a := ip("10.150.3.4")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Resolve(a, s, rs, now)
	}
}

// Zamanlamalı kurallar: her aday kuralın zamanlaması sorgu yolunda denetlenir.
func BenchmarkResolveScheduled(b *testing.B) {
	var rules []Rule
	for i := 0; i < 200; i++ {
		g := r(uint32(i+1000), SelectorGroup, "grp"+string(rune('a'+i%26))+string(rune('a'+i/26)), 20, i)
		g.Schedule = &Schedule{Days: []time.Weekday{1, 2, 3, 4, 5}, Start: 12 * 60, End: 14 * 60}
		rules = append(rules, g)
	}
	rs, _ := Compile(rules, Options{DefaultPolicyID: 1, Location: time.UTC})
	s := sess("veli", "x", "y", "grpzz", "grpab")
	a := ip("10.150.3.4")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Resolve(a, s, rs, now)
	}
}

// Birden çok zaman aralığı: herhangi biri tutarsa kural etkin; gece
// yarısını aşan aralık tek aralıktaki gibi önceki günden sayılır.
func TestResolveMultiSchedule(t *testing.T) {
	social := r(44, SelectorGroup, "Domain Users", 5, 10)
	social.Schedules = []Schedule{
		{Days: []time.Weekday{1, 2, 3, 4, 5}, Start: 12 * 60, End: 14 * 60},
		{Days: []time.Weekday{1, 2, 3, 4, 5}, Start: 18 * 60, End: 20 * 60},
		{Days: []time.Weekday{5}, Start: 22 * 60, End: 2 * 60}, // Cuma 22:00 - Cumartesi 02:00
	}
	rs := mustCompile(t, social)
	day := func(d, h, m int) time.Time { return time.Date(2026, 10, 12+d, h, m, 0, 0, time.UTC) } // 12.10 Pazartesi
	for _, tc := range []struct {
		at    time.Time
		rule  uint32
		index int
	}{
		{day(0, 11, 59), 0, -1},
		{day(0, 12, 0), 44, 0},
		{day(0, 13, 59), 44, 0},
		{day(0, 14, 0), 0, -1},
		{day(2, 19, 30), 44, 1},
		{day(5, 13, 0), 0, -1}, // Cumartesi: ilk iki aralık yok
		{day(4, 23, 0), 44, 2},
		{day(5, 1, 30), 44, 2}, // Cuma'da başlayan aralık
		{day(6, 1, 30), 0, -1}, // Pazar 01:30: Cumartesi'de başlayan aralık yok
	} {
		ss := sess("veli", "Domain Users")
		ss.ExpiresAt = tc.at.Add(time.Minute)
		d := Resolve(ip("10.0.0.1"), ss, rs, tc.at)
		if d.RuleID != tc.rule {
			t.Errorf("%s: kural %d, beklenen %d", tc.at.Format("Mon 15:04"), d.RuleID, tc.rule)
		}
		if got := social.ActiveRange(tc.at, time.UTC); got != tc.index {
			t.Errorf("%s: aralık %d, beklenen %d", tc.at.Format("Mon 15:04"), got, tc.index)
		}
	}
	// Eski tek aralık alanı da çalışır; ActiveRange zamanlamasızda 0.
	if plain := r(1, SelectorUser, "ahmet", 1, 1); plain.ActiveRange(now, time.UTC) != 0 {
		t.Error("zamanlamasız kural her zaman etkin")
	}
	bad := r(2, SelectorUser, "ahmet", 1, 1)
	bad.Schedules = []Schedule{{Start: 0, End: 60}, {Start: 0, End: 2000}}
	if err := ValidateRule(&bad); err == nil || !strings.Contains(err.Error(), "aralığı 2") {
		t.Errorf("geçersiz ikinci aralık: %v", err)
	}
	bad.Schedules = make([]Schedule, MaxSchedules+1)
	if err := ValidateRule(&bad); err == nil {
		t.Error("aralık sınırı")
	}
}

// Aynı kural çok aralıkla: sorgu yolu ek bellek ayırmaz.
func BenchmarkResolveScheduledMulti(b *testing.B) {
	var rules []Rule
	for i := 0; i < 200; i++ {
		g := r(uint32(i+1000), SelectorGroup, "grp"+string(rune('a'+i%26))+string(rune('a'+i/26)), 20, i)
		g.Schedules = []Schedule{{Days: []time.Weekday{1, 2, 3, 4, 5}, Start: 12 * 60, End: 14 * 60},
			{Days: []time.Weekday{1, 2, 3, 4, 5}, Start: 18 * 60, End: 20 * 60}}
		rules = append(rules, g)
	}
	rs, _ := Compile(rules, Options{DefaultPolicyID: 1, Location: time.UTC})
	s := sess("veli", "x", "y", "grpzz", "grpab")
	a := ip("10.150.3.4")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Resolve(a, s, rs, now)
	}
}
