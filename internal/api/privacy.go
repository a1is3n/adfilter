package api

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/a1is3n/adfilter/internal/authz"
	"github.com/a1is3n/adfilter/internal/store"
)

// KVKK: kullanıcı adı (ve kullanıcıyı belirleyen SID/grup) içeren veriler
// yalnızca logs yetkisine döner. Diğer yetkilerde aynı uçlar gizlenmiş
// biçimde cevap verir; arayüz yalnızca gösterimi değil, API de veriyi saklar.

// Hidden gizlenen değerlerin yerine yazılan metindir.
const Hidden = "(gizli)"

func canSeeUsers(ctx context.Context) bool {
	p := principalFrom(ctx)
	return p != nil && p.Perms.Has(authz.Logs)
}

// canSeeUserRules kullanıcı seçicilerini ve kişiye özel kural sonuçlarını
// görebilenlerdir: manage (kuralları düzenler) ve logs; yalnızca view göremez.
func canSeeUserRules(ctx context.Context) bool {
	p := principalFrom(ctx)
	return p == nil || p.Perms.Has(authz.Logs) || p.Perms.Has(authz.Manage)
}

// redactRules kullanıcı seçicilerini (ad, SID) ve kullanıcı seçicisi olan
// kuralların açıklamasını gizler. Kuralları düzenlemesi gereken yöneticiler (manage) ve logs yetkisi
// görür; yalnızca izleyiciler (view) görmez.
func redactRules(ctx context.Context, rules []store.Rule) []store.Rule {
	if canSeeUserRules(ctx) {
		return rules
	}
	out := make([]store.Rule, len(rules))
	for i, r := range rules {
		if r.Type == "user" {
			r.Selector, r.SID = Hidden, ""
		}
		sels := make([]store.RuleSelector, len(r.Selectors))
		for j, s := range r.Selectors {
			if s.Type == "user" {
				s.Selector, s.SID = Hidden, ""
				r.Comment = Hidden
			}
			sels[j] = s
		}
		if r.Type == "user" {
			r.Comment = Hidden
		}
		r.Selectors = sels
		out[i] = r
	}
	return out
}

// auditPersonalKeys denetim kaydı verisinde gizlenen alanlardır.
var auditPersonalKeys = map[string]bool{"username": true, "user": true, "user_sid": true, "groups": true,
	"principal": true, "display_name": true}

// redactAudit logs yetkisi olmayanlar için denetim kayıtlarındaki kişisel
// verileri gizler: oturum ve log araması ayrıntıları, kullanıcı kuralları ve
// başarısız giriş denemelerinin kullanıcı adı. Değişikliği yapan yönetici
// (actor) panel kullanıcısıdır ve görünür kalır.
func redactAudit(ctx context.Context, es []store.AuditEntry) []store.AuditEntry {
	if canSeeUsers(ctx) {
		return es
	}
	for i := range es {
		e := &es[i]
		switch e.Action {
		case "login_failed", "login_denied", "login_blocked":
			e.Actor = Hidden
		}
		e.Before = redactJSON(e.Before)
		e.After = redactJSON(e.After)
	}
	return es
}

func redactJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw
	}
	b, err := json.Marshal(redactValue(v))
	if err != nil {
		return raw
	}
	return b
}

func hasUserSelector(v any) bool {
	l, _ := v.([]any)
	for _, s := range l {
		if m, ok := s.(map[string]any); ok && m["type"] == "user" {
			return true
		}
	}
	return false
}

// redactSelector karardaki eşleşen seçiciyi ("user:ahmet") logs yetkisi
// olmayanlar için gizler.
func redactSelector(ctx context.Context, s string) string {
	if strings.HasPrefix(s, "user:") && !canSeeUsers(ctx) {
		return "user:" + Hidden
	}
	return s
}

func redactValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		// Kullanıcı seçicisi (veya eski biçimde kullanıcı kuralı); kuralda
		// kullanıcı seçicisi varsa açıklaması da gizlenir.
		userRule := x["type"] == "user" || hasUserSelector(x["selectors"])
		for k, val := range x {
			switch {
			case auditPersonalKeys[strings.ToLower(k)]:
				x[k] = Hidden
			case userRule && (k == "selector" || k == "sid" || k == "comment"):
				x[k] = Hidden
			default:
				x[k] = redactValue(val)
			}
		}
		return x
	case []any:
		for i := range x {
			x[i] = redactValue(x[i])
		}
		return x
	}
	return v
}
