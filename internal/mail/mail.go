// Package mail, uyarı ve rapor e-postalarını SMTP ile gönderir: STARTTLS
// (587), doğrudan TLS (465) veya şifresiz (yalnızca kimlik doğrulamasız iç
// röle için). Kimlik doğrulama yalnızca TLS üzerinden yapılır (AUTH PLAIN).
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// Güvenlik kipleri.
const (
	SecurityStartTLS = "starttls"
	SecurityTLS      = "tls"
	SecurityNone     = "none"
)

// Config SMTP sunucu ayarlarıdır.
type Config struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"` // starttls | tls | none
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	From     string `json:"from"` // "adfilter <adfilter@example.com>" veya yalın adres
}

// Validate ayarları denetler.
func (c *Config) Validate() error {
	if c.Host == "" {
		return errors.New("SMTP sunucusu gerekli")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("SMTP portu 1-65535 olmalı")
	}
	switch c.Security {
	case SecurityStartTLS, SecurityTLS:
	case SecurityNone:
		if c.Username != "" {
			return errors.New("şifresiz bağlantıda kimlik doğrulama yapılamaz; STARTTLS veya TLS seçin")
		}
	default:
		return fmt.Errorf("güvenlik %q: starttls, tls veya none olmalı", c.Security)
	}
	if _, err := mail.ParseAddress(c.From); err != nil {
		return fmt.Errorf("gönderen adresi %q geçersiz", c.From)
	}
	return nil
}

// ParseRecipients virgül, noktalı virgül veya satır sonuyla ayrılmış adresleri
// ayrıştırır.
func ParseRecipients(list []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, item := range list {
		for _, s := range strings.FieldsFunc(item, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			a, err := mail.ParseAddress(s)
			if err != nil {
				return nil, fmt.Errorf("geçersiz e-posta adresi %q", s)
			}
			if k := strings.ToLower(a.Address); !seen[k] {
				seen[k] = true
				out = append(out, a.Address)
			}
		}
	}
	return out, nil
}

// Attachment bir e-posta ekidir.
type Attachment struct {
	Name        string
	ContentType string // ör. text/csv; charset=utf-8
	Data        []byte
}

// Message gönderilecek e-postadır.
type Message struct {
	To          []string
	Subject     string
	Text        string // düz metin gövde (UTF-8)
	Attachments []Attachment
}

// Sender e-posta göndericisidir.
type Sender struct {
	// RootCAs sunucu sertifikası doğrulaması içindir (sistem kökleri + iç CA);
	// nil ise sistem kökleri.
	RootCAs *x509.CertPool
	Timeout time.Duration // bağlantı ve tüm oturum; varsayılan 30 sn
	Now     func() time.Time
}

// Send mesajı gönderir.
func (s *Sender) Send(ctx context.Context, c Config, m Message) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(m.To) == 0 {
		return errors.New("alıcı yok")
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	from, _ := mail.ParseAddress(c.From)
	body, err := s.build(from, m)
	if err != nil {
		return err
	}

	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	tc := &tls.Config{ServerName: c.Host, RootCAs: s.RootCAs, MinVersion: tls.VersionTLS12}
	d := &net.Dialer{}
	var conn net.Conn
	if c.Security == SecurityTLS {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tc}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("SMTP sunucusuna (%s) bağlanılamadı: %w", addr, err)
	}
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("SMTP: %w", err)
	}
	defer cl.Close()
	if err := cl.Hello(helloName()); err != nil {
		return fmt.Errorf("SMTP EHLO: %w", err)
	}
	if c.Security == SecurityStartTLS {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("SMTP sunucusu STARTTLS desteklemiyor")
		}
		if err := cl.StartTLS(tc); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
	}
	if c.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.Host)); err != nil {
			return fmt.Errorf("SMTP kimlik doğrulama: %w", err)
		}
	}
	if err := cl.Mail(from.Address); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	for _, to := range m.To {
		if err := cl.Rcpt(to); err != nil {
			return fmt.Errorf("SMTP RCPT TO %s: %w", to, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := w.Write(body); err != nil {
		w.Close()
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	return cl.Quit()
}

func helloName() string {
	if h, err := os.Hostname(); err == nil && h != "" && !strings.ContainsAny(h, " \t") {
		return h
	}
	return "localhost"
}

func (s *Sender) build(from *mail.Address, m Message) ([]byte, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	var b bytes.Buffer
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", from.String())
	hdr("To", strings.Join(m.To, ", "))
	hdr("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	hdr("Date", now().Format(time.RFC1123Z))
	hdr("Message-ID", "<"+randHex(12)+"@"+domainOf(from.Address)+">")
	hdr("MIME-Version", "1.0")
	hdr("Auto-Submitted", "auto-generated")

	text := func() error {
		hdr("Content-Type", "text/plain; charset=utf-8")
		hdr("Content-Transfer-Encoding", "quoted-printable")
		b.WriteString("\r\n")
		qp := quotedprintable.NewWriter(&b)
		if _, err := qp.Write([]byte(strings.ReplaceAll(m.Text, "\n", "\r\n"))); err != nil {
			return err
		}
		return qp.Close()
	}
	if len(m.Attachments) == 0 {
		if err := text(); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	boundary := "adfilter-" + randHex(12)
	hdr("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
	b.WriteString("\r\n--" + boundary + "\r\n")
	if err := text(); err != nil {
		return nil, err
	}
	for _, a := range m.Attachments {
		b.WriteString("\r\n--" + boundary + "\r\n")
		ct := a.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		name := mime.QEncoding.Encode("utf-8", a.Name)
		hdr("Content-Type", ct+`; name="`+name+`"`)
		hdr("Content-Disposition", `attachment; filename="`+name+`"`)
		hdr("Content-Transfer-Encoding", "base64")
		b.WriteString("\r\n")
		enc := base64.StdEncoding.EncodeToString(a.Data)
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc + "\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes(), nil
}

func randHex(n int) string {
	buf := make([]byte, n)
	rand.Read(buf)
	return hex.EncodeToString(buf)
}

func domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return addr[i+1:]
	}
	return "localhost"
}
