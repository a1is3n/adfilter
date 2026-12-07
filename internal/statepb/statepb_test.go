package statepb

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/a1is3n/adfilter/gen/adfilterv1"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

func TestRoundTrip(t *testing.T) {
	ttl := uint32(30)
	now := time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)
	in := &state.Delta{
		Version: 42, Full: true,
		Settings: &state.Settings{DefaultPolicy: 1, Timezone: "Europe/Istanbul", FilterFQDN: "filtre.corp.local",
			BlockPageHost: "engel", BlockPageIPv4: "10.0.0.10", BlockPageIPv6: "fd00::10", BlockTTL: &ttl,
			ExemptDomains: []string{"corp.local"}, LogExempt: true, SessionTTL: 900, SharedHosts: []string{"10.0.9.5", "10.0.10.0/24"},
			Forwarders: []state.Forwarder{{Domain: "ortak.example", Servers: []string{"10.50.0.10:53"}}}, Upstreams: []string{"9.9.9.9:53"}},
		Policies: []filter.Policy{{ID: 1, Name: "p", BlockedCategories: []string{"ads"}, Whitelist: []string{"a.example"},
			Blacklist: []string{"b.example"}, SafeSearch: true, AllowlistOnly: true, BlockResponse: filter.RespZeroIP}},
		Rules: []policy.Rule{{ID: 3, SelectorType: policy.SelectorGroup, Selector: "IT", SID: "S-1-5-21-1-2-3-4",
			PolicyID: 1, Priority: 20, Enabled: true, Schedule: &policy.Schedule{Days: []time.Weekday{1, 5}, Start: 480, End: 1080}}},
		Categories: []state.CategoryMeta{{ID: 7, Name: "ads", SHA256: "abc", Count: 10}},
		Sessions: []policy.Session{{IP: netip.MustParseAddr("10.0.0.5"), Username: "ahmet", UserSID: "S-1-5-21-9", Groups: []policy.Group{{SID: "S-1-5-21-1", Name: "IT"}}, LastSeen: now},
			{IP: netip.MustParseAddr("10.0.0.6"), Username: "12345678901", Source: policy.SourceRadius, LastSeen: now}},
		DeletedPolicies:   []uint32{9},
		DeletedRules:      []uint32{8},
		DeletedCategories: []uint32{7},
		DeletedSessions:   []netip.Addr{netip.MustParseAddr("10.0.0.9")},
		Touches:           []state.Touch{{IP: netip.MustParseAddr("10.0.0.5"), LastSeen: now}},
	}
	// Tel üzerinden geçir
	b, err := proto.Marshal(ToProto(in))
	if err != nil {
		t.Fatal(err)
	}
	var u pb.StateUpdate
	if err := proto.Unmarshal(b, &u); err != nil {
		t.Fatal(err)
	}
	out, err := FromProto(&u)
	if err != nil {
		t.Fatal(err)
	}
	for i := range out.Sessions {
		out.Sessions[i].LastSeen = out.Sessions[i].LastSeen.UTC()
	}
	for i := range out.Touches {
		out.Touches[i].LastSeen = out.Touches[i].LastSeen.UTC()
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("gidiş-dönüş farklı:\n%+v\n%+v", in, out)
	}

	// Merkezi liste girdileri: eski düğümler için domainler düz listelere de
	// yazılır; yeni düğüm yalnızca girdileri kullanır (Scope taşınmaz).
	entries := []filter.ListEntry{{ID: 4, Allow: true, Domain: "c.example", Width: filter.WidthAll, Scope: "tüm politikalar"},
		{ID: 5, Domain: "d.example", Width: 1}}
	u2 := ToProto(&state.Delta{Policies: []filter.Policy{{ID: 2, Name: "q", Entries: entries}}})
	if pp := u2.Policies[0]; !slices.Equal(pp.Whitelist, []string{"c.example"}) || !slices.Equal(pp.Blacklist, []string{"d.example"}) {
		t.Fatalf("eski düğüm listeleri: %v %v", pp.Whitelist, pp.Blacklist)
	}
	out2, err := FromProto(u2)
	if err != nil {
		t.Fatal(err)
	}
	entries[0].Scope = ""
	if p := out2.Policies[0]; p.Whitelist != nil || p.Blacklist != nil || !reflect.DeepEqual(p.Entries, entries) {
		t.Fatalf("girdiler: %+v", p)
	}
	// Çok seçicili kural: eski düğümler tek seçici alanlarından ilk seçiciyi,
	// kilitli kuralda ilk ip/subnet seçicisini okur.
	rules := []policy.Rule{
		{ID: 5, Selectors: []policy.Selector{{Type: policy.SelectorGroup, Value: "IT", SID: "S-1-5-21-1"},
			{Type: policy.SelectorSubnet, Value: "10.0.5.0/24"}}, PolicyID: 1, Priority: 10, Enabled: true},
		{ID: 6, Selectors: []policy.Selector{{Type: policy.SelectorGroup, Value: "Misafir"},
			{Type: policy.SelectorSubnet, Value: "10.99.0.0/16"}}, PolicyID: 1, Priority: 20, Locked: true, Enabled: true},
	}
	u3 := ToProto(&state.Delta{Rules: rules})
	if r := u3.Rules[0]; r.SelectorType != "group" || r.Selector != "IT" || r.Sid != "S-1-5-21-1" || len(r.Selectors) != 2 {
		t.Fatalf("eski düğüm alanları: %+v", r)
	}
	if r := u3.Rules[1]; r.SelectorType != "subnet" || r.Selector != "10.99.0.0/16" || r.Sid != "" {
		t.Fatalf("kilitli kuralda eski düğüm alanları ağ seçicisi olmalı: %+v", r)
	}
	out3, err := FromProto(u3)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out3.Rules, rules) {
		t.Fatalf("seçiciler gidiş-dönüş:\n%+v\n%+v", rules, out3.Rules)
	}

	// Birden çok zaman aralığı: eski düğümler ilk aralığı okur.
	sched := []policy.Rule{{ID: 7, SelectorType: policy.SelectorGroup, Selector: "Domain Users", PolicyID: 1, Enabled: true,
		Schedules: []policy.Schedule{{Days: []time.Weekday{1, 2}, Start: 720, End: 840}, {Start: 1080, End: 1200}}}}
	u4 := ToProto(&state.Delta{Rules: sched})
	if r := u4.Rules[0]; r.Schedule == nil || r.Schedule.StartMinute != 720 || len(r.Schedules) != 2 {
		t.Fatalf("eski düğüm aralığı: %+v", r)
	}
	out4, err := FromProto(u4)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out4.Rules, sched) {
		t.Fatalf("aralıklar gidiş-dönüş:\n%+v\n%+v", sched, out4.Rules)
	}

	if _, err := FromProto(&pb.StateUpdate{Policies: []*pb.Policy{{Id: 1, Entries: []*pb.ListEntry{{Id: 1, Domain: "x.example"}}}}}); err == nil {
		t.Fatal("kapsamsız girdi reddedilmeli")
	}

	if _, err := FromProto(&pb.StateUpdate{DeletedSessions: []string{"bad"}}); err == nil {
		t.Fatal("geçersiz IP reddedilmeli")
	}
	if _, err := FromProto(&pb.StateUpdate{Rules: []*pb.Rule{{Id: 1, Schedule: &pb.Schedule{Days: []int32{9}}}}}); err == nil {
		t.Fatal("geçersiz gün reddedilmeli")
	}
}
