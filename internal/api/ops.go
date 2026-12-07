package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/authz"
	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/report"
	"github.com/a1is3n/adfilter/internal/store"
)

// StatsSource dashboard ve rapor sorgularıdır (*logdb.DB).
type StatsSource interface {
	report.Source
	Series(ctx context.Context, r logdb.Range) (string, []logdb.Point, error)
}

// Ops sistem durumu ve e-posta işlemleridir (apiserver).
type Ops interface {
	Status(ctx context.Context) (any, error)
	TestMail(ctx context.Context, actor store.Actor, to []string) ([]string, error)
	SendReport(ctx context.Context, actor store.Actor) ([]string, error)
}

// location ayarlardaki saat dilimini döner.
func (s *Server) location(ctx context.Context) *time.Location {
	if st, err := s.Store.GetSettings(ctx); err == nil && st.Timezone != "" {
		if loc, err := time.LoadLocation(st.Timezone); err == nil {
			return loc
		}
	}
	if loc, err := time.LoadLocation(policy.DefaultTimezone); err == nil {
		return loc
	}
	return time.UTC
}

// parseRange "range" (24h, 7d, 30d, 90d; varsayılan 24h) veya from/to (RFC
// 3339) parametrelerini okur. En fazla 400 gün.
func parseRange(r *http.Request, loc *time.Location, now time.Time) (logdb.Range, error) {
	v := r.URL.Query()
	rg := logdb.Range{To: now, TZ: loc}
	switch v.Get("range") {
	case "", "24h":
		rg.From = now.Add(-24 * time.Hour)
	case "7d":
		rg.From = now.AddDate(0, 0, -7)
	case "30d":
		rg.From = now.AddDate(0, 0, -30)
	case "90d":
		rg.From = now.AddDate(0, 0, -90)
	default:
		return rg, errors.New("range 24h, 7d, 30d veya 90d olmalı")
	}
	for _, f := range []struct {
		name string
		dst  *time.Time
	}{{"from", &rg.From}, {"to", &rg.To}} {
		if s := v.Get(f.name); s != "" {
			t, err := time.Parse(time.RFC3339, s)
			if err != nil {
				return rg, errors.New(f.name + ": RFC 3339 zaman bekleniyor")
			}
			*f.dst = t
		}
	}
	if !rg.From.Before(rg.To) {
		return rg, errors.New("from, to'dan önce olmalı")
	}
	if rg.To.Sub(rg.From) > 400*24*time.Hour {
		return rg, errors.New("aralık en fazla 400 gün olabilir")
	}
	return rg, nil
}

func (s *Server) statsUnavailable(w http.ResponseWriter) bool {
	if s.Stats == nil {
		writeErr(w, http.StatusServiceUnavailable, "sorgu logları yapılandırılmamış (ClickHouse)")
		return true
	}
	return false
}

func (s *Server) statsErr(w http.ResponseWriter, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	s.Log.Error("özet sorgusu başarısız", "err", err)
	writeErr(w, http.StatusBadGateway, "özetler okunamadı (ClickHouse)")
}

// dashboard: GET /api/v1/dashboard?range=24h|7d|30d|90d (veya from/to)
//
// Toplamlar, zaman serisi, kategori dağılımı ve en çok engellenen domainler
// view yetkisiyle görülür. Kullanıcı adı içeren "en aktif kullanıcılar"
// yalnızca logs yetkisine döner; görüntülenmesi audit log'a yazılır (aynı
// kişi için 10 dakikada bir).
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	if s.statsUnavailable(w) {
		return
	}
	rg, err := parseRange(r, s.location(r.Context()), time.Now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	out := map[string]any{"from": rg.From.UTC(), "to": rg.To.UTC(), "timezone": rg.TZ.String()}
	tot, err := s.Stats.Totals(ctx, rg)
	if err != nil {
		s.statsErr(w, err)
		return
	}
	out["totals"] = tot
	bucket, pts, err := s.Stats.Series(ctx, rg)
	if err != nil {
		s.statsErr(w, err)
		return
	}
	out["bucket"], out["series"] = bucket, pts
	cats, err := s.Stats.Categories(ctx, rg)
	if err != nil {
		s.statsErr(w, err)
		return
	}
	out["categories"] = nonNilSlice(cats)
	top, err := s.Stats.TopBlocked(ctx, rg, 10)
	if err != nil {
		s.statsErr(w, err)
		return
	}
	out["top_blocked"] = nonNilSlice(top)
	if principalFrom(ctx).Perms.Has(authz.Logs) {
		if s.liveStart(actorFrom(ctx).Name, map[string]string{"view": "dashboard_users"}, rg.From) {
			if err := s.Store.RecordAudit(ctx, actorFrom(ctx), "view_users", EntityQueryLog, "dashboard",
				map[string]string{"from": rg.From.UTC().Format(time.RFC3339), "to": rg.To.UTC().Format(time.RFC3339)}); err != nil {
				s.fail(w, r, err)
				return
			}
		}
		users, err := s.Stats.Users(ctx, rg, 10)
		if err != nil {
			s.statsErr(w, err)
			return
		}
		names := make([]string, len(users))
		for i := range users {
			names[i] = users[i].Username
		}
		ps, err := s.people(ctx, names)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for i := range users {
			users[i].Username, users[i].DisplayName, users[i].Person = maskPerson(ps, users[i].Username)
		}
		out["top_users"] = nonNilSlice(users)
	}
	writeJSON(w, http.StatusOK, out)
}

func nonNilSlice[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

// getReport: GET /api/v1/reports/{kind}?range=|from=&to=&format=csv|json&limit=
//
// kind: categories, groups, domains (view) veya users (logs; her indirme
// audit log'a yazılır).
func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	if s.statsUnavailable(w) {
		return
	}
	kind := r.PathValue("kind")
	if !slices.Contains(report.Kinds, kind) {
		writeErr(w, http.StatusNotFound, "bilinmeyen rapor: "+kind)
		return
	}
	ctx := r.Context()
	if kind == report.KindUsers && !principalFrom(ctx).Perms.Has(authz.Logs) {
		s.audit(ctx, actorFrom(ctx), "denied", EntityQueryLog, "report_users", map[string]string{"path": r.URL.Path})
		writeErr(w, http.StatusForbidden, "kullanıcı raporu için logs yetkisi gerekli")
		return
	}
	rg, err := parseRange(r, s.location(ctx), time.Now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > 1000 {
			writeErr(w, http.StatusBadRequest, "limit 1-1000 olmalı")
			return
		}
	}
	format := r.URL.Query().Get("format")
	if format != "" && format != "csv" && format != "json" {
		writeErr(w, http.StatusBadRequest, "format csv veya json olmalı")
		return
	}
	if kind == report.KindUsers {
		if err := s.Store.RecordAudit(ctx, actorFrom(ctx), "report", EntityQueryLog, kind, map[string]string{
			"from": rg.From.UTC().Format(time.RFC3339), "to": rg.To.UTC().Format(time.RFC3339), "format": format}); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	// Ekranda RADIUS kişileri maskeli; logs yetkisiyle CSV indirmede tam
	// kullanıcı adı ve ayrı "Ad Soyad" sütunu.
	t, err := report.Build(ctx, s.Stats, kind, rg, limit, report.Options{Names: PeopleNames(s.Store), Full: format == "csv"})
	if err != nil {
		s.statsErr(w, err)
		return
	}
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+report.FileName(kind, rg)+`"`)
		w.WriteHeader(http.StatusOK)
		w.Write(t.CSV())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kind": kind, "title": report.Title(kind), "from": rg.From.UTC(),
		"to": rg.To.UTC(), "items": t.Raw})
}

// getStatus: GET /api/v1/status — sistem durumu.
func (s *Server) getStatus(w http.ResponseWriter, r *http.Request) {
	if s.Ops == nil {
		writeErr(w, http.StatusServiceUnavailable, "sistem durumu kullanılamıyor")
		return
	}
	doc, err := s.Ops.Status(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

// listAlerts: GET /api/v1/alerts — süren ve son 7 günde düzelen uyarılar.
func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) {
	al, err := s.Store.ListAlerts(r.Context(), time.Now().AddDate(0, 0, -7))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, al)
}

type notifyView struct {
	store.NotifyDoc
	PasswordSet bool `json:"smtp_password_set"`
}

func notifyOut(d *store.NotifyDoc) notifyView {
	v := notifyView{NotifyDoc: *d, PasswordSet: d.PasswordSet()}
	v.NotifySettings = d.NotifySettings.Masked()
	return v
}

// getNotify: GET /api/v1/notify — SMTP parolası dönmez (smtp_password_set).
func (s *Server) getNotify(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.GetNotify(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(d.Version))
	writeJSON(w, http.StatusOK, notifyOut(d))
}

// putNotify: PUT /api/v1/notify — smtp_password verilmezse kayıtlı parola
// korunur; "" parolayı siler (IP bazlı relay: kullanıcı adı ve parola boş).
func (s *Server) putNotify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		store.NotifySettings
		SMTPPassword *string `json:"smtp_password"`
	}
	if !decode(w, r, &in) {
		return
	}
	ver, ok := ifMatchVersion(w, r)
	if !ok {
		return
	}
	in.SMTP.Password = ""
	if in.SMTPPassword != nil {
		in.SMTP.Password = *in.SMTPPassword
	}
	in.SMTP.Host = strings.TrimSpace(in.SMTP.Host)
	// Kullanıcı bazlı rapor kullanıcı adı taşır (logs yetkisi, KVKK): açmak
	// ve açıkken alıcılarını değiştirmek logs yetkisi ister; manage tek başına
	// raporu başka bir adrese gönderemez.
	if !principalFrom(r.Context()).Perms.Has(authz.Logs) {
		cur, err := s.Store.GetNotify(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		was, now := cur.Report, in.Report
		if now.IncludeUsers && (!was.IncludeUsers || !sameRecipients(was.Recipients, now.Recipients)) {
			s.audit(r.Context(), actorFrom(r.Context()), "denied", store.EntityNotify, "",
				map[string]any{"reason": "user_report_needs_logs"})
			writeErr(w, http.StatusForbidden,
				"kullanıcı bazlı raporu açmak veya açıkken alıcılarını değiştirmek için log yetkisi (logs) gerekir")
			return
		}
	}
	d, err := s.Store.UpdateNotify(r.Context(), actorFrom(r.Context()), in.NotifySettings, in.SMTPPassword == nil, ver)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(d.Version))
	writeJSON(w, http.StatusOK, notifyOut(d))
}

// sameRecipients alıcı listelerini sıra ve büyük/küçük harf gözetmeden karşılaştırır.
func sameRecipients(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, x := range in {
			if x = strings.ToLower(strings.TrimSpace(x)); x != "" {
				out = append(out, x)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

// testMail: POST /api/v1/notify/test {"to": [...]} — to boşsa kayıtlı alıcılar.
func (s *Server) testMail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		To []string `json:"to"`
	}
	if r.ContentLength != 0 && !decode(w, r, &in) {
		return
	}
	if s.Ops == nil {
		writeErr(w, http.StatusServiceUnavailable, "e-posta kullanılamıyor")
		return
	}
	actor := actorFrom(r.Context())
	to, err := s.Ops.TestMail(r.Context(), actor, in.To)
	s.audit(r.Context(), actor, "test_mail", store.EntityNotify, "", map[string]any{"to": to, "ok": err == nil})
	if err != nil {
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			writeErr(w, http.StatusBadRequest, ve.Msg)
			return
		}
		// Ayrıntı (bağlantı hatası, sunucunun ilk yanıt satırı) yalnızca loga
		// yazılır: yanıt iç ağdaki servisleri yoklamak için kullanılamasın.
		s.Log.Warn("deneme e-postası gönderilemedi", "event", "test_mail_failed", "actor", actor.Name, "err", err)
		writeErr(w, http.StatusBadGateway, "e-posta gönderilemedi; SMTP ayarlarını ve sunucu logunu denetleyin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent_to": to})
}

// sendReportNow: POST /api/v1/notify/report — zamanlanmış raporu hemen gönderir.
func (s *Server) sendReportNow(w http.ResponseWriter, r *http.Request) {
	if s.Ops == nil {
		writeErr(w, http.StatusServiceUnavailable, "e-posta kullanılamıyor")
		return
	}
	to, err := s.Ops.SendReport(r.Context(), actorFrom(r.Context()))
	if err != nil {
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			writeErr(w, http.StatusBadRequest, ve.Msg)
			return
		}
		s.Log.Warn("rapor gönderilemedi", "event", "report_failed", "actor", actorFrom(r.Context()).Name, "err", err)
		writeErr(w, http.StatusBadGateway, "rapor gönderilemedi; SMTP ayarlarını ve sunucu logunu denetleyin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent_to": to})
}
