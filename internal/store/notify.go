package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/mail"
)

// EntityNotify bildirim ayarlarının audit varlık adıdır.
const EntityNotify = "notify"

// NotifySettings e-posta bildirim ayarlarıdır. DNS düğümlerine gönderilmez.
//
// SMTP parolası veritabanına düz metin yazılmaz: SMTPPasswordEnc'te anahtar
// dosyasıyla (Store.Secrets, secretbox) şifreli durur; SMTP.Password yalnızca
// bellekte (çözülmüş) bulunur. Kimlik doğrulama isteğe bağlıdır: IP bazlı
// relay için kullanıcı adı ve parola boş bırakılır.
type NotifySettings struct {
	SMTP            mail.Config `json:"smtp"`
	SMTPPasswordEnc string      `json:"smtp_password_enc,omitempty"`
	// Uyarılar (düğüm, dizin, liste, ClickHouse, sertifika).
	AlertsEnabled   bool           `json:"alerts_enabled"`
	AlertRecipients []string       `json:"alert_recipients"`
	Report          ReportSchedule `json:"report"`
}

// ReportSchedule zamanlanmış e-posta raporudur. Varsayılan özet kullanıcı adı
// içermez (grup, kategori ve engellenen domainler); IncludeUsers kullanıcı
// bazlı raporu ekler (açılıp kapanması audit log'a ayrıca yazılır).
type ReportSchedule struct {
	Enabled      bool     `json:"enabled"`
	Recipients   []string `json:"recipients"`
	Period       string   `json:"period"`  // weekly (varsayılan) | daily
	Weekday      int      `json:"weekday"` // 0=Pazar ... 6=Cumartesi; haftalıkta, varsayılan 1
	Hour         int      `json:"hour"`    // yerel saat 0-23, varsayılan 8
	IncludeUsers bool     `json:"include_users"`
	TopN         int      `json:"top_n"` // tablolardaki en fazla satır, varsayılan 20
}

// Rapor dönemleri.
const (
	PeriodWeekly = "weekly"
	PeriodDaily  = "daily"
)

// Normalize boş alanları varsayılanlarla doldurur.
func (r *ReportSchedule) Normalize() {
	if r.Period == "" {
		r.Period = PeriodWeekly
	}
	if r.TopN <= 0 {
		r.TopN = 20
	}
}

// NotifyDoc bildirim ayarlarının kayıtlı hâlidir.
type NotifyDoc struct {
	NotifySettings
	Version        int32      `json:"version"`
	UpdatedAt      time.Time  `json:"updated_at"`
	ReportLastSent *time.Time `json:"report_last_sent"`
	// PasswordError kayıtlı parola çözülemediyse sebebidir (ör. anahtar
	// dosyası değişti); bu durumda e-posta gönderilemez.
	PasswordError string `json:"smtp_password_error,omitempty"`

	legacyPlain bool // eski kayıt: parola düz metin (açılışta şifrelenir)
}

// PasswordSet kayıtlı bir SMTP parolası olup olmadığını döner.
func (d *NotifyDoc) PasswordSet() bool { return d.SMTPPasswordEnc != "" || d.SMTP.Password != "" }

// Masked parolayı (düz ve şifreli) çıkarılmış bir kopya döner (REST ve audit için).
func (n NotifySettings) Masked() NotifySettings {
	n.SMTP.Password = ""
	n.SMTPPasswordEnc = ""
	return n
}

// ErrNoSecretKey SMTP parolası saklamak için anahtar dosyası olmadığını belirtir.
var errNoSecretKey = invalid("SMTP parolasını saklamak için anahtar dosyası gerekli (ADFILTER_SECRET_KEY_FILE, compose: secrets/secret_key)")

// GetNotify bildirim ayarlarını (SMTP parolası çözülmüş) döner.
func (s *Store) GetNotify(ctx context.Context) (*NotifyDoc, error) {
	row, err := s.q.GetNotifySettings(ctx)
	if err != nil {
		return nil, mapPgErr(err)
	}
	return s.notifyDoc(row.Data, row.Version, row.UpdatedAt, row.ReportLastSent)
}

func (s *Store) notifyDoc(data []byte, v int32, at time.Time, last *time.Time) (*NotifyDoc, error) {
	d := &NotifyDoc{Version: v, UpdatedAt: at, ReportLastSent: last}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &d.NotifySettings); err != nil {
			return nil, err
		}
	}
	switch {
	case d.SMTPPasswordEnc != "" && s.Secrets == nil:
		d.SMTP.Password, d.PasswordError = "", "SMTP parolası şifreli ama anahtar dosyası yapılandırılmamış (ADFILTER_SECRET_KEY_FILE)"
	case d.SMTPPasswordEnc != "":
		pw, err := s.Secrets.Open(d.SMTPPasswordEnc)
		if err != nil {
			d.SMTP.Password, d.PasswordError = "", "SMTP parolası çözülemedi: "+err.Error()
		} else {
			d.SMTP.Password = pw
		}
	case d.SMTP.Password != "":
		d.legacyPlain = true
	}
	if d.SMTP.Security == "" {
		d.SMTP.Security = mail.SecurityStartTLS
	}
	if d.SMTP.Port == 0 {
		d.SMTP.Port = 587
	}
	d.Report.Normalize()
	return d, nil
}

// UpdateNotify bildirim ayarlarını değiştirir. keepPassword true ise kayıtlı
// SMTP parolası korunur (arayüz parolayı hiç görmez); değilse in.SMTP.Password
// yeni paroladır ("" => parola yok). Kullanıcı bazlı raporun açılması ve
// kapanması ayrı audit kaydıdır. Parola audit'e yazılmaz.
func (s *Store) UpdateNotify(ctx context.Context, a Actor, in NotifySettings, keepPassword bool, expectedVersion int32) (*NotifyDoc, error) {
	var err error
	in.Report.Normalize()
	in.SMTPPasswordEnc = ""
	if in.AlertRecipients, err = mail.ParseRecipients(in.AlertRecipients); err != nil {
		return nil, invalid("uyarı alıcıları: %v", err)
	}
	if in.Report.Recipients, err = mail.ParseRecipients(in.Report.Recipients); err != nil {
		return nil, invalid("rapor alıcıları: %v", err)
	}
	r := in.Report
	switch {
	case r.Period != PeriodWeekly && r.Period != PeriodDaily:
		return nil, invalid("rapor dönemi weekly veya daily olmalı")
	case r.Weekday < 0 || r.Weekday > 6:
		return nil, invalid("rapor günü 0-6 olmalı")
	case r.Hour < 0 || r.Hour > 23:
		return nil, invalid("rapor saati 0-23 olmalı")
	case r.TopN > 500:
		return nil, invalid("rapor satır sayısı en fazla 500")
	}
	smtpUsed := in.AlertsEnabled || in.Report.Enabled || in.SMTP.Host != ""
	if smtpUsed {
		if err := in.SMTP.Validate(); err != nil {
			return nil, invalid("%v", err)
		}
	}
	if in.AlertsEnabled && len(in.AlertRecipients) == 0 {
		return nil, invalid("uyarılar için en az bir alıcı gerekli")
	}
	if in.Report.Enabled && len(in.Report.Recipients) == 0 {
		return nil, invalid("rapor için en az bir alıcı gerekli")
	}
	var out *NotifyDoc
	err = s.write(ctx, a, false, func(m *mut) error {
		row, err := m.q.GetNotifySettings(ctx)
		if err != nil {
			return err
		}
		before, err := s.notifyDoc(row.Data, row.Version, row.UpdatedAt, row.ReportLastSent)
		if err != nil {
			return err
		}
		changed := false
		hasPassword := false
		switch {
		case keepPassword && before.SMTPPasswordEnc != "":
			in.SMTPPasswordEnc, hasPassword = before.SMTPPasswordEnc, true // çözülemese de olduğu gibi korunur
		case keepPassword:
			in.SMTP.Password = before.SMTP.Password // eski düz metin kayıt
		default:
			changed = in.SMTP.Password != before.SMTP.Password || before.PasswordError != ""
		}
		if in.SMTP.Password != "" {
			if s.Secrets == nil {
				return errNoSecretKey
			}
			if in.SMTPPasswordEnc, err = s.Secrets.Seal(in.SMTP.Password); err != nil {
				return err
			}
			hasPassword = true
		}
		if hasPassword && in.SMTP.Username == "" {
			return invalid("SMTP parolası için kullanıcı adı gerekli (IP bazlı relay için ikisini de boş bırakın)")
		}
		if !hasPassword && in.SMTP.Username != "" {
			return invalid("SMTP kullanıcı adı girildiyse parola da gerekli (IP bazlı relay için ikisini de boş bırakın)")
		}
		stored := in
		stored.SMTP.Password = ""
		data, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		nr, err := m.q.UpdateNotifySettings(ctx, dbq.UpdateNotifySettingsParams{Data: data, ExpectedVersion: expectedVersion})
		if err != nil {
			return versionErr(err)
		}
		if out, err = s.notifyDoc(nr.Data, nr.Version, nr.UpdatedAt, nr.ReportLastSent); err != nil {
			return err
		}
		type pw struct {
			Changed bool `json:"smtp_password_changed"`
		}
		after := struct {
			NotifySettings
			pw
		}{in.Masked(), pw{changed}}
		if err := m.audit("update", EntityNotify, "", before.Masked(), after); err != nil {
			return err
		}
		if in.Report.IncludeUsers != before.Report.IncludeUsers {
			action := "user_report_disabled"
			if in.Report.IncludeUsers {
				action = "user_report_enabled"
			}
			return m.audit(action, EntityNotify, "report", nil, map[string]any{"recipients": in.Report.Recipients})
		}
		return nil
	})
	return out, err
}

// EncryptLegacyNotify önceki sürümün düz metin sakladığı SMTP parolasını
// şifreler (açılışta). Anahtar yoksa veya parola zaten şifreliyse bir şey
// yapmaz; true dönerse şifrelendi.
func (s *Store) EncryptLegacyNotify(ctx context.Context) (bool, error) {
	if s.Secrets == nil {
		return false, nil
	}
	d, err := s.GetNotify(ctx)
	if err != nil || !d.legacyPlain {
		return false, err
	}
	_, err = s.UpdateNotify(ctx, Actor{Name: "system"}, d.NotifySettings, false, d.Version)
	return err == nil, err
}

// SetReportLastSent zamanlanmış raporun son gönderim zamanını kaydeder.
func (s *Store) SetReportLastSent(ctx context.Context, at time.Time) error {
	return s.q.SetReportLastSent(ctx, &at)
}

// ---- Uyarılar ----

// Alert bir uyarının kayıtlı durumudur.
type Alert struct {
	Key                string     `json:"key"`
	Kind               string     `json:"kind"`
	Severity           string     `json:"severity"`
	Title              string     `json:"title"`
	Detail             string     `json:"detail"`
	FirstSeen          time.Time  `json:"first_seen"`
	LastSeen           time.Time  `json:"last_seen"`
	NotifiedAt         *time.Time `json:"notified_at"`
	ResolvedAt         *time.Time `json:"resolved_at"`
	ResolvedNotifiedAt *time.Time `json:"resolved_notified_at"`
}

func alertDoc(a dbq.Alert) Alert {
	return Alert{Key: a.Key, Kind: a.Kind, Severity: a.Severity, Title: a.Title, Detail: a.Detail, FirstSeen: a.FirstSeen,
		LastSeen: a.LastSeen, NotifiedAt: a.NotifiedAt, ResolvedAt: a.ResolvedAt, ResolvedNotifiedAt: a.ResolvedNotifiedAt}
}

// ListAlerts süren uyarıları ve since'ten beri düzelenleri döner.
func (s *Store) ListAlerts(ctx context.Context, since time.Time) ([]Alert, error) {
	rows, err := s.q.ListAlerts(ctx, &since)
	if err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(rows))
	for _, r := range rows {
		out = append(out, alertDoc(r))
	}
	return out, nil
}

// OpenAlerts süren uyarıları ve düzeldiği henüz bildirilmemiş olanları döner.
func (s *Store) OpenAlerts(ctx context.Context) ([]Alert, error) {
	rows, err := s.q.OpenAlerts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(rows))
	for _, r := range rows {
		out = append(out, alertDoc(r))
	}
	return out, nil
}

// UpsertAlert uyarıyı açar veya sürdüğünü kaydeder.
func (s *Store) UpsertAlert(ctx context.Context, key, kind, severity, title, detail string, at time.Time) (Alert, error) {
	r, err := s.q.UpsertAlert(ctx, dbq.UpsertAlertParams{Key: key, Kind: kind, Severity: severity, Title: title, Detail: detail, At: at})
	return alertDoc(r), err
}

// ResolveAlert uyarıyı düzelmiş olarak işaretler.
func (s *Store) ResolveAlert(ctx context.Context, key string, at time.Time) error {
	return s.q.ResolveAlert(ctx, dbq.ResolveAlertParams{Key: key, At: &at})
}

// MarkAlertNotified uyarı e-postasının gönderildiğini kaydeder; resolved
// true ise "düzeldi" e-postası.
func (s *Store) MarkAlertNotified(ctx context.Context, key string, resolved bool, at time.Time) error {
	if resolved {
		return s.q.MarkAlertResolvedNotified(ctx, dbq.MarkAlertResolvedNotifiedParams{Key: key, At: &at})
	}
	return s.q.MarkAlertNotified(ctx, dbq.MarkAlertNotifiedParams{Key: key, At: &at})
}

// PruneAlerts before'dan önce düzelmiş uyarıları siler.
func (s *Store) PruneAlerts(ctx context.Context, before time.Time) (int64, error) {
	return s.q.PruneAlerts(ctx, &before)
}

// GetAlert bir uyarıyı döner; yoksa ErrNotFound.
func (s *Store) GetAlert(ctx context.Context, key string) (Alert, error) {
	r, err := s.q.GetAlert(ctx, key)
	if err != nil {
		return Alert{}, mapPgErr(err)
	}
	return alertDoc(r), nil
}
