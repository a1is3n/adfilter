// Package mailtest, testler için STARTTLS, TLS ve AUTH PLAIN destekli bellek
// içi bir SMTP sunucusudur.
package mailtest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Mail sunucunun aldığı bir iletidir.
type Mail struct {
	From string
	To   []string
	Data string
	Auth string // "kullanıcı:parola" (AUTH PLAIN), yoksa boş
	TLS  bool
}

// Server bir SMTP sunucusudur.
type Server struct {
	Addr     string
	Host     string
	Port     int
	Pool     *x509.CertPool // sunucu sertifikasının kökü
	Implicit bool           // doğrudan TLS (465 gibi)
	// Fail doluysa MAIL FROM bu hatayla reddedilir.
	Fail string

	mu    sync.Mutex
	mails []Mail
	tls   *tls.Config
	ch    chan Mail
}

// Start sunucuyu başlatır; implicit true ise bağlantı baştan TLS'tir.
func Start(t testing.TB, implicit bool) *Server {
	t.Helper()
	cert, pool := selfSigned(t)
	s := &Server{Pool: pool, Implicit: implicit, ch: make(chan Mail, 100),
		tls: &tls.Config{Certificates: []tls.Certificate{cert}}}
	var ln net.Listener
	var err error
	if implicit {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", s.tls)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s.Addr = ln.Addr().String()
	s.Host = "127.0.0.1"
	s.Port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

// Mails alınan iletileri döner.
func (s *Server) Mails() []Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Mail{}, s.mails...)
}

// Wait bir sonraki iletiyi bekler.
func (s *Server) Wait(t testing.TB, d time.Duration) Mail {
	t.Helper()
	select {
	case m := <-s.ch:
		return m
	case <-time.After(d):
		t.Fatal("e-posta gelmedi")
		return Mail{}
	}
}

// None d boyunca ileti gelmediğini doğrular.
func (s *Server) None(t testing.TB, d time.Duration) {
	t.Helper()
	select {
	case m := <-s.ch:
		t.Fatalf("beklenmeyen e-posta: %s", firstLine(m.Data, "Subject:"))
	case <-time.After(d):
	}
}

func firstLine(data, prefix string) string {
	for _, l := range strings.Split(data, "\r\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	_, isTLS := c.(*tls.Conn)
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	reply := func(line string) {
		w.WriteString(line + "\r\n")
		w.Flush()
	}
	reply("220 mailtest ESMTP")
	var m Mail
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			w.WriteString("250-mailtest\r\n")
			if !isTLS {
				w.WriteString("250-STARTTLS\r\n")
			}
			reply("250 AUTH PLAIN")
		case cmd == "STARTTLS":
			reply("220 hazır")
			tc := tls.Server(c, s.tls)
			if tc.Handshake() != nil {
				return
			}
			c, isTLS = tc, true
			r, w = bufio.NewReader(c), bufio.NewWriter(c)
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN"):]))
			parts := strings.Split(string(raw), "\x00")
			if len(parts) == 3 {
				m.Auth = parts[1] + ":" + parts[2]
			}
			reply("235 tamam")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			if s.Fail != "" {
				reply("550 " + s.Fail)
				continue
			}
			m.From = strings.Trim(line[len("MAIL FROM:"):], "<> ")
			reply("250 tamam")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			m.To = append(m.To, strings.Trim(line[len("RCPT TO:"):], "<> "))
			reply("250 tamam")
		case cmd == "DATA":
			reply("354 devam")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			m.Data, m.TLS = b.String(), isTLS
			s.mu.Lock()
			s.mails = append(s.mails, m)
			s.mu.Unlock()
			s.ch <- m
			m = Mail{Auth: m.Auth}
			reply("250 kuyruğa alındı")
		case cmd == "QUIT":
			reply("221 güle güle")
			return
		default:
			reply("250 tamam")
		}
	}
}

func selfSigned(t testing.TB) (tls.Certificate, *x509.CertPool) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mailtest"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}
