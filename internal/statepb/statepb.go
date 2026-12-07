// Package statepb, state.Delta ile gRPC mesajı (adfilterv1.StateUpdate)
// arasında dönüşüm yapar.
package statepb

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/a1is3n/adfilter/gen/adfilterv1"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

// ToProto deltayı gRPC mesajına çevirir.
func ToProto(d *state.Delta) *pb.StateUpdate {
	u := &pb.StateUpdate{Version: d.Version, Full: d.Full,
		DeletedPolicies: d.DeletedPolicies, DeletedRules: d.DeletedRules, DeletedCategories: d.DeletedCategories}
	if s := d.Settings; s != nil {
		u.Settings = &pb.Settings{DefaultPolicy: s.DefaultPolicy, Timezone: s.Timezone, FilterFqdn: s.FilterFQDN,
			BlockPageHost: s.BlockPageHost, BlockPageIpv4: s.BlockPageIPv4, BlockPageIpv6: s.BlockPageIPv6,
			BlockTtl: state.DefaultBlockTTL, ExemptDomains: s.ExemptDomains, LogExempt: s.LogExempt,
			SessionTtlSeconds: uint32(s.SessionTTLDuration() / time.Second), SharedHosts: s.SharedHosts,
			GelfAddress: s.GELFAddress, GelfTls: s.GELFTLS, Upstreams: s.Upstreams}
		for _, f := range s.Forwarders {
			u.Settings.Forwarders = append(u.Settings.Forwarders, &pb.Forwarder{Domain: f.Domain, Servers: f.Servers})
		}
		if s.BlockTTL != nil {
			u.Settings.BlockTtl = *s.BlockTTL
		}
	}
	for _, p := range d.Policies {
		pp := &pb.Policy{Id: p.ID, Name: p.Name, BlockedCategories: p.BlockedCategories,
			Whitelist: slices.Clone(p.Whitelist), Blacklist: slices.Clone(p.Blacklist), Safesearch: p.SafeSearch,
			AllowlistOnly: p.AllowlistOnly, BlockResponse: string(p.BlockResponse)}
		for _, e := range p.Entries {
			pp.Entries = append(pp.Entries, &pb.ListEntry{Id: e.ID, Allow: e.Allow, Domain: e.Domain, Width: e.Width})
			// Girdileri tanımayan (eski) düğümler aynı domainleri düz listelerden alır.
			if e.Allow {
				pp.Whitelist = append(pp.Whitelist, e.Domain)
			} else {
				pp.Blacklist = append(pp.Blacklist, e.Domain)
			}
		}
		u.Policies = append(u.Policies, pp)
	}
	for _, r := range d.Rules {
		// Seçicileri tanımayan eski düğümler tek seçici alanlarını okur (kilit
		// yalnızca ağ seçicisinde geçerli olduğundan kilitli kuralda ağ seçicisi).
		first := r.Primary()
		pr := &pb.Rule{Id: r.ID, SelectorType: string(first.Type), Selector: first.Value, Sid: first.SID,
			PolicyId: r.PolicyID, Priority: int32(r.Priority), Locked: r.Locked, Enabled: r.Enabled}
		// Tek seçicili kural yalnızca tek seçici alanlarıyla gider (snapshot küçük kalır).
		if len(r.Selectors) > 1 {
			for _, s := range r.Selectors {
				pr.Selectors = append(pr.Selectors, &pb.Selector{Type: string(s.Type), Value: s.Value, Sid: s.SID})
			}
		}
		if scheds := r.Scheds(); len(scheds) > 0 {
			pr.Schedule = scheduleToProto(&scheds[0])
			if len(scheds) > 1 {
				for i := range scheds {
					pr.Schedules = append(pr.Schedules, scheduleToProto(&scheds[i]))
				}
			}
		}
		u.Rules = append(u.Rules, pr)
	}
	for _, c := range d.Categories {
		u.Categories = append(u.Categories, &pb.Category{Id: c.ID, Name: c.Name, Sha256: c.SHA256, DomainCount: c.Count,
			BlockResponse: string(c.BlockResponse)})
	}
	for _, s := range d.Sessions {
		ps := &pb.Session{Ip: s.IP.Unmap().String(), Username: s.Username, UserSid: s.UserSID, Source: s.Source,
			LastSeen: timestamppb.New(s.LastSeen)}
		for _, g := range s.Groups {
			ps.Groups = append(ps.Groups, &pb.Group{Sid: g.SID, Name: g.Name})
		}
		u.Sessions = append(u.Sessions, ps)
	}
	for _, ip := range d.DeletedSessions {
		u.DeletedSessions = append(u.DeletedSessions, ip.Unmap().String())
	}
	for _, t := range d.Touches {
		u.Touches = append(u.Touches, &pb.SessionTouch{Ip: t.IP.Unmap().String(), LastSeen: timestamppb.New(t.LastSeen)})
	}
	return u
}

func scheduleToProto(s *policy.Schedule) *pb.Schedule {
	out := &pb.Schedule{StartMinute: int32(s.Start), EndMinute: int32(s.End)}
	for _, day := range s.Days {
		out.Days = append(out.Days, int32(day))
	}
	return out
}

func scheduleFromProto(rule uint32, s *pb.Schedule) (*policy.Schedule, error) {
	out := &policy.Schedule{Start: int(s.StartMinute), End: int(s.EndMinute)}
	for _, day := range s.Days {
		if day < 0 || day > 6 {
			return nil, fmt.Errorf("kural %d: geçersiz gün %d", rule, day)
		}
		out.Days = append(out.Days, time.Weekday(day))
	}
	return out, nil
}

func parseIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("geçersiz IP %q", s)
	}
	return ip.Unmap(), nil
}

// FromProto gRPC mesajını deltaya çevirir. Biçimsel olarak bozuk alanlar hata
// döner; anlamsal doğrulama state.Build tarafından yapılır.
func FromProto(u *pb.StateUpdate) (*state.Delta, error) {
	d := &state.Delta{Version: u.Version, Full: u.Full,
		DeletedPolicies: u.DeletedPolicies, DeletedRules: u.DeletedRules, DeletedCategories: u.DeletedCategories}
	if s := u.Settings; s != nil {
		ttl := s.BlockTtl
		d.Settings = &state.Settings{DefaultPolicy: s.DefaultPolicy, Timezone: s.Timezone, FilterFQDN: s.FilterFqdn,
			BlockPageHost: s.BlockPageHost, BlockPageIPv4: s.BlockPageIpv4, BlockPageIPv6: s.BlockPageIpv6,
			BlockTTL: &ttl, ExemptDomains: append([]string{}, s.ExemptDomains...), LogExempt: s.LogExempt,
			SessionTTL: int(s.SessionTtlSeconds), SharedHosts: append([]string{}, s.SharedHosts...),
			GELFAddress: s.GelfAddress, GELFTLS: s.GelfTls, Upstreams: append([]string{}, s.Upstreams...)}
		for _, f := range s.Forwarders {
			d.Settings.Forwarders = append(d.Settings.Forwarders, state.Forwarder{Domain: f.Domain, Servers: append([]string{}, f.Servers...)})
		}
	}
	for _, p := range u.Policies {
		fp := filter.Policy{ID: p.Id, Name: p.Name, BlockedCategories: p.BlockedCategories,
			Whitelist: p.Whitelist, Blacklist: p.Blacklist, SafeSearch: p.Safesearch,
			AllowlistOnly: p.AllowlistOnly, BlockResponse: filter.BlockResponse(p.BlockResponse)}
		if len(p.Entries) > 0 {
			// Düz listeler girdilerin kopyasıdır (eski düğümler için).
			fp.Whitelist, fp.Blacklist = nil, nil
			for _, e := range p.Entries {
				if e.Width == 0 {
					return nil, fmt.Errorf("politika %d: liste girdisi %d kapsamsız", p.Id, e.Id)
				}
				fp.Entries = append(fp.Entries, filter.ListEntry{ID: e.Id, Allow: e.Allow, Domain: e.Domain, Width: e.Width})
			}
		}
		d.Policies = append(d.Policies, fp)
	}
	for _, r := range u.Rules {
		pr := policy.Rule{ID: r.Id, SelectorType: policy.SelectorType(r.SelectorType), Selector: r.Selector, SID: r.Sid,
			PolicyID: r.PolicyId, Priority: int(r.Priority), Locked: r.Locked, Enabled: r.Enabled}
		if len(r.Selectors) > 0 {
			// Seçiciler doluysa tek seçici alanları yalnızca eski düğümler içindir.
			pr.SelectorType, pr.Selector, pr.SID = "", "", ""
			for _, s := range r.Selectors {
				pr.Selectors = append(pr.Selectors, policy.Selector{Type: policy.SelectorType(s.Type), Value: s.Value, SID: s.Sid})
			}
		}
		if len(r.Schedules) > 0 {
			for _, s := range r.Schedules {
				sch, err := scheduleFromProto(r.Id, s)
				if err != nil {
					return nil, err
				}
				pr.Schedules = append(pr.Schedules, *sch)
			}
		} else if r.Schedule != nil {
			sch, err := scheduleFromProto(r.Id, r.Schedule)
			if err != nil {
				return nil, err
			}
			pr.Schedule = sch
		}
		d.Rules = append(d.Rules, pr)
	}
	for _, c := range u.Categories {
		d.Categories = append(d.Categories, state.CategoryMeta{ID: c.Id, Name: c.Name, SHA256: c.Sha256, Count: c.DomainCount,
			BlockResponse: filter.BlockResponse(c.BlockResponse)})
	}
	for _, s := range u.Sessions {
		ip, err := parseIP(s.Ip)
		if err != nil {
			return nil, err
		}
		ps := policy.Session{IP: ip, Username: s.Username, UserSID: s.UserSid, Source: s.Source, LastSeen: s.LastSeen.AsTime()}
		for _, g := range s.Groups {
			ps.Groups = append(ps.Groups, policy.Group{SID: g.Sid, Name: g.Name})
		}
		d.Sessions = append(d.Sessions, ps)
	}
	for _, s := range u.DeletedSessions {
		ip, err := parseIP(s)
		if err != nil {
			return nil, err
		}
		d.DeletedSessions = append(d.DeletedSessions, ip)
	}
	for _, t := range u.Touches {
		ip, err := parseIP(t.Ip)
		if err != nil {
			return nil, err
		}
		d.Touches = append(d.Touches, state.Touch{IP: ip, LastSeen: t.LastSeen.AsTime()})
	}
	return d, nil
}
