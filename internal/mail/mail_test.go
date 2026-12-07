package mail

import (
	"context"
	"encoding/base64"
	"mime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/mail/mailtest"
)

func TestSend(t *testing.T) {
	for _, implicit := range []bool{false, true} {
		srv := mailtest.Start(t, implicit)
		sec := SecurityStartTLS
		if implicit {
			sec = SecurityTLS
		}
		c := Config{Host: srv.Host, Port: srv.Port, Security: sec, Username: "svc_mail", Password: "gizli",
			From: "adfilter <adfilter@example.com>"}
		s := &Sender{RootCAs: srv.Pool}
		csv := []byte("kategori;engellenen\nads;3\n")
		err := s.Send(context.Background(), c, Message{To: []string{"it@example.com", "ahmet@example.com"},
			Subject: "Haftalık rapor: çğüşıö", Text: "Merhaba\nsatır 2", Attachments: []Attachment{
				{Name: "kategoriler.csv", ContentType: "text/csv; charset=utf-8", Data: csv}}})
		if err != nil {
			t.Fatalf("%s: %v", sec, err)
		}
		m := srv.Wait(t, 5*time.Second)
		if !m.TLS || m.Auth != "svc_mail:gizli" || m.From != "adfilter@example.com" ||
			!slices.Equal(m.To, []string{"it@example.com", "ahmet@example.com"}) {
			t.Fatalf("%s: %+v", sec, m)
		}
		var subj string
		for _, l := range strings.Split(m.Data, "\r\n") {
			if v, ok := strings.CutPrefix(l, "Subject: "); ok {
				subj, _ = new(mime.WordDecoder).DecodeHeader(v)
			}
		}
		if subj != "Haftalık rapor: çğüşıö" {
			t.Errorf("konu %q", subj)
		}
		if !strings.Contains(m.Data, base64.StdEncoding.EncodeToString(csv)) || !strings.Contains(m.Data, "kategoriler.csv") {
			t.Errorf("ek yok:\n%s", m.Data)
		}
	}
}

func TestSendErrors(t *testing.T) {
	srv := mailtest.Start(t, false)
	c := Config{Host: srv.Host, Port: srv.Port, Security: SecurityStartTLS, From: "adfilter@example.com"}
	// Sertifika iç CA ile doğrulanmadan gönderilmez.
	if err := (&Sender{}).Send(context.Background(), c, Message{To: []string{"a@b.tr"}, Subject: "x"}); err == nil {
		t.Error("doğrulanmayan sertifika reddedilmeli")
	}
	srv.Fail = "kota doldu"
	err := (&Sender{RootCAs: srv.Pool}).Send(context.Background(), c, Message{To: []string{"a@b.tr"}, Subject: "x"})
	if err == nil || !strings.Contains(err.Error(), "kota doldu") {
		t.Errorf("sunucu hatası iletilmeli: %v", err)
	}
	for _, bad := range []Config{
		{Host: "x", Port: 25, Security: SecurityNone, Username: "u", From: "a@b.tr"},
		{Host: "x", Port: 0, Security: SecurityTLS, From: "a@b.tr"},
		{Host: "x", Port: 25, Security: "ssl", From: "a@b.tr"},
		{Host: "x", Port: 25, Security: SecurityTLS, From: "yok"},
	} {
		if bad.Validate() == nil {
			t.Errorf("geçersiz kabul edildi: %+v", bad)
		}
	}
}

func TestParseRecipients(t *testing.T) {
	got, err := ParseRecipients([]string{"it@example.com; Ahmet <ahmet@example.com>", "IT@example.com\nveli@example.com"})
	if err != nil || !slices.Equal(got, []string{"it@example.com", "ahmet@example.com", "veli@example.com"}) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := ParseRecipients([]string{"yanlış"}); err == nil {
		t.Error("geçersiz adres reddedilmeli")
	}
}
