package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/policy"
)

// EntityQueryLog ham sorgu logu erişimlerinin audit varlık adıdır.
const EntityQueryLog = "query_log"

// LogSearcher ham sorgu logu aramasıdır (*logdb.DB).
type LogSearcher interface {
	Search(ctx context.Context, q logdb.Query) ([]logdb.Row, bool, error)
}

// DefaultLogRange, başlangıç verilmezse aranacak süredir.
const DefaultLogRange = time.Hour

// searchLogs: GET /api/v1/logs
//
//	from, to   RFC 3339 (varsayılan: son 1 saat); [from, to)
//	user       kullanıcı adı ("EXAMPLE\\ahmet", "ahmet@example.internal" ve "ahmet" aynıdır) ya
//	           da RADIUS kişisi: ad soyadın parçası, son 4 hane, "*******4471"
//	           veya panel metni "Ad Soyad (*******4471)" (people.go)
//	person     RADIUS kişi numarası (user ile birlikte verilmez)
//	ip         IP veya subnet (10.1.2.0/24)
//	domain     domain ve alt domainleri
//	action     allow | block
//	category, group, node
//	policy     politika ID'si (policy_id)
//	rule       kural ID'si (rule_id)
//	limit      1..1000 (varsayılan 100)
//
// Sonuç yeniden eskiye sıralıdır; truncated true ise sonraki sayfa için
// to = son satırın ts değeri verilir. Kişi araması yapıldıysa yanıtta
// matched_people (en çok MaxPeopleMatch) ve aşıldıysa people_truncated olur. Her arama, filtreleriyle birlikte
// sonuç dönmeden önce audit log'a yazılır; yazılamazsa arama yapılmaz.
func (s *Server) searchLogs(w http.ResponseWriter, r *http.Request) {
	if s.Logs == nil {
		writeErr(w, http.StatusServiceUnavailable, "sorgu logları yapılandırılmamış (ClickHouse)")
		return
	}
	q, filter, err := parseLogQuery(r, time.Now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	live := r.URL.Query().Get("live") == "1"
	if live {
		filter["live"] = "1"
	}
	// RADIUS kişileri: tam kullanıcı adlarıyla aranır; audit'e yalnızca
	// yazılan metin veya kişi numarası girer.
	var pm peopleMatch
	if raw := strings.TrimSpace(r.URL.Query().Get("user")); raw != "" || filter["person"] != "" {
		person, _ := strconv.ParseInt(filter["person"], 10, 64)
		if pm, err = s.matchPeople(r.Context(), raw, person); err != nil {
			s.fail(w, r, err)
			return
		}
		if pm.ok {
			q.User, q.Users = "", pm.users
			if raw != "" {
				filter["user"] = raw
			}
		}
	}
	if !live || s.liveStart(actorFrom(r.Context()).Name, filter, q.From) {
		if err := s.Store.RecordAudit(r.Context(), actorFrom(r.Context()), "search", EntityQueryLog, "", filter); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	rows, truncated, err := s.Logs.Search(r.Context(), q)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		s.Log.Error("sorgu logu araması başarısız", "err", err)
		writeErr(w, http.StatusBadGateway, "sorgu logları okunamadı (ClickHouse)")
		return
	}
	if rows == nil {
		rows = []logdb.Row{}
	}
	// RADIUS kişileri maskeli: "Ad Soyad (*******1234)" (people.go).
	names := make([]string, len(rows))
	for i := range rows {
		names[i] = rows[i].Username
	}
	ps, err := s.people(r.Context(), names)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for i := range rows {
		rows[i].Username, rows[i].DisplayName, rows[i].Person = maskPerson(ps, rows[i].Username)
	}
	out := map[string]any{"rows": rows, "truncated": truncated, "from": q.From.UTC(), "to": q.To.UTC()}
	if pm.ok {
		out["matched_people"] = pm.matched
		if pm.more {
			out["people_truncated"] = true
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// liveAuditTTL canlı akışta aynı filtrenin yeniden audit'e yazılmadığı süredir.
const liveAuditTTL = 10 * time.Minute

// liveMark audit'e yazılmış bir canlı akışın zamanı ve başlangıç sınırıdır.
type liveMark struct {
	at   time.Time
	from time.Time
}

// liveStart canlı akış yoklamasının audit'e yazılıp yazılmayacağını belirler:
// akışın başlangıcı ve her filtre değişikliği yazılır; aynı filtreyle gelen
// yoklamalar liveAuditTTL boyunca yazılmaz. Yazılmama yalnızca ileri doğru
// kayan yoklamalar içindir: audit'e yazılan başlangıçtan daha eskiye uzanan
// bir istek (canlı bayrağıyla geçmişi okuma denemesi) her zaman yazılır. Süre
// kayan değildir; kesintisiz bir akış her liveAuditTTL'de bir yeniden yazılır.
func (s *Server) liveStart(actor string, filter map[string]string, from time.Time) bool {
	keys := make([]string, 0, len(filter))
	for k, v := range filter {
		if k != "from" && k != "to" && k != "limit" {
			keys = append(keys, k+"="+v)
		}
	}
	slices.Sort(keys)
	key := actor + "|" + strings.Join(keys, "&")
	now := time.Now()
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	for k, m := range s.liveAudit {
		if now.Sub(m.at) >= liveAuditTTL {
			delete(s.liveAudit, k)
		}
	}
	// 1 sn pay: istemci ile sunucu saatinin yuvarlama farkı.
	if m, ok := s.liveAudit[key]; ok && !from.Before(m.from.Add(-time.Second)) {
		return false
	}
	s.liveAudit[key] = liveMark{at: now, from: from}
	return true
}

// parseLogQuery parametreleri okur; ikinci dönüş değeri audit kaydına
// yazılacak filtredir (yalnızca verilen alanlar ve etkin zaman aralığı).
func parseLogQuery(r *http.Request, now time.Time) (logdb.Query, map[string]string, error) {
	v := r.URL.Query()
	for k := range v {
		switch k {
		case "from", "to", "user", "person", "ip", "domain", "action", "category", "group", "node", "policy", "rule", "limit", "live":
		default:
			return logdb.Query{}, nil, errors.New("bilinmeyen parametre: " + k)
		}
	}
	q := logdb.Query{To: now, Limit: 100}
	filter := map[string]string{}
	parseTime := func(name string, dst *time.Time) error {
		if s := v.Get(name); s != "" {
			t, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return errors.New(name + ": RFC 3339 zaman bekleniyor (ör. 2026-10-16T09:00:00+03:00)")
			}
			*dst = t
		}
		return nil
	}
	if err := parseTime("to", &q.To); err != nil {
		return q, nil, err
	}
	q.From = q.To.Add(-DefaultLogRange)
	if err := parseTime("from", &q.From); err != nil {
		return q, nil, err
	}
	if !q.From.Before(q.To) {
		return q, nil, errors.New("from, to'dan önce olmalı")
	}
	filter["from"], filter["to"] = q.From.UTC().Format(time.RFC3339Nano), q.To.UTC().Format(time.RFC3339Nano)

	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > logdb.MaxLimit {
			return q, nil, errors.New("limit 1-" + strconv.Itoa(logdb.MaxLimit) + " olmalı")
		}
		q.Limit = n
	}
	filter["limit"] = strconv.Itoa(q.Limit)
	if s := strings.TrimSpace(v.Get("user")); s != "" {
		if len(strings.Fields(s)) > MaxNameParts {
			return q, nil, errors.New("user: en çok " + strconv.Itoa(MaxNameParts) + " kelime")
		}
		q.User = policy.NormalizeUser(s)
		filter["user"] = q.User
	}
	if s := strings.TrimSpace(v.Get("person")); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 {
			return q, nil, errors.New("person: pozitif bir kişi numarası bekleniyor")
		}
		if q.User != "" {
			return q, nil, errors.New("user ve person birlikte verilemez")
		}
		filter["person"] = s
	}
	if s := strings.TrimSpace(v.Get("ip")); s != "" {
		p, err := parsePrefix(s)
		if err != nil {
			return q, nil, err
		}
		q.IP = p
		filter["ip"] = p.String()
	}
	if s := strings.TrimSpace(v.Get("domain")); s != "" {
		d, ok := domain.Normalize(s)
		if !ok {
			return q, nil, errors.New("geçersiz domain: " + s)
		}
		q.Domain = d
		filter["domain"] = d
	}
	if s := v.Get("action"); s != "" {
		if s != "allow" && s != "block" {
			return q, nil, errors.New("action allow veya block olmalı")
		}
		q.Action = s
		filter["action"] = s
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{{"category", &q.Category}, {"group", &q.Group}, {"node", &q.Node}} {
		if s := strings.TrimSpace(v.Get(f.name)); s != "" {
			*f.dst = s
			filter[f.name] = s
		}
	}
	for _, f := range []struct {
		name string
		dst  *uint32
	}{{"policy", &q.Policy}, {"rule", &q.Rule}} {
		if s := strings.TrimSpace(v.Get(f.name)); s != "" {
			n, err := strconv.ParseUint(s, 10, 32)
			if err != nil || n == 0 {
				return q, nil, errors.New(f.name + ": pozitif bir ID bekleniyor")
			}
			*f.dst = uint32(n)
			filter[f.name] = s
		}
	}
	return q, filter, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, errors.New("geçersiz subnet: " + s)
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, errors.New("geçersiz IP: " + s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
