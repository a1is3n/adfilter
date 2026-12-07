package clickhouse

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewValidation(t *testing.T) {
	for _, c := range []Config{
		{URL: "http://ch:8123", User: "u", Password: "p"},
		{URL: "https://", User: "u", Password: "p"},
		{URL: "https://ch:9443", User: "u"},
		{URL: "https://ch:9443", User: "u", Password: "p", CAFile: "/yok"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%+v kabul edilmemeli", c)
		}
	}
}

func TestRequests(t *testing.T) {
	var got *http.Request
	var body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		switch {
		case strings.Contains(r.URL.Query().Get("query"), "hata"):
			w.Header().Set("X-ClickHouse-Exception-Code", "60")
			w.WriteHeader(404)
			io.WriteString(w, "Code: 60. DB::Exception: Unknown table")
		case strings.Contains(r.URL.Query().Get("query"), "yarida"):
			io.WriteString(w, "{\"a\":1}\nCode: 241. DB::Exception: Memory limit exceeded\n")
		case strings.Contains(r.URL.Query().Get("query"), "SELECT"):
			io.WriteString(w, "{\"a\":1}\n\n{\"a\":2}\n")
		}
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	c, err := New(Config{URL: srv.URL, User: "adfilter_api", Password: "gizli", CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if err := c.Insert(ctx, "adfilter.dns_log", "tok1", []byte("gz")); err != nil {
		t.Fatal(err)
	}
	q := got.URL.Query()
	if got.Header.Get("X-ClickHouse-User") != "adfilter_api" || got.Header.Get("X-ClickHouse-Key") != "gizli" ||
		got.Header.Get("Content-Encoding") != "gzip" || body != "gz" ||
		q.Get("query") != "INSERT INTO adfilter.dns_log FORMAT JSONEachRow" || q.Get("insert_deduplication_token") != "tok1" ||
		q.Get("async_insert") != "0" || q.Get("database") != "" {
		t.Errorf("insert isteği: %v %v", got.Header, q)
	}
	if strings.Contains(got.URL.String(), "gizli") {
		t.Error("parola URL'de olmamalı")
	}

	type row struct{ A int }
	rows, err := QueryRows[row](ctx, c.WithDatabase("adfilter"), "SELECT a FROM t WHERE x = {x:String}", Params{"x": "1' OR 1=1"})
	if err != nil || len(rows) != 2 || rows[1].A != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	q = got.URL.Query()
	if q.Get("param_x") != "1' OR 1=1" || q.Get("database") != "adfilter" || q.Get("readonly") != "2" ||
		!strings.HasSuffix(q.Get("query"), "FORMAT JSONEachRow") {
		t.Errorf("sorgu: %v", q)
	}

	err = c.Exec(ctx, "hata", nil)
	var e *Error
	if !errors.As(err, &e) || e.Code != 60 || e.Status != 404 || Rejected(err) {
		t.Errorf("hata: %#v", err)
	}
	if err := c.Query(ctx, "SELECT yarida", nil, func([]byte) error { return nil }); err == nil ||
		!strings.Contains(err.Error(), "Memory limit") {
		t.Errorf("yarıda kalan sorgu: %v", err)
	}
}

func TestErrorCode(t *testing.T) {
	res := &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(
		"Code: 27. DB::Exception: Cannot parse input"))}
	err := readError(res)
	if !Rejected(err) {
		t.Errorf("%v", err)
	}
	if Rejected(errors.New("bağlantı reddedildi")) {
		t.Error("ağ hatası reddedilmiş sayılmamalı")
	}
}

// Ağ hatasının metninde URL (sorgu parametreleri, ör. aranan kullanıcı
// adları) olmamalı; loglara gider.
func TestNetErrorHidesParams(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close() // bağlantı reddedilir
	c, err := New(Config{URL: srv.URL, User: "u", Password: "p", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Exec(context.Background(), "SELECT {users:Array(String)}", Params{"users": "['12345678901']"})
	if err == nil || strings.Contains(err.Error(), "12345678901") || strings.Contains(err.Error(), "param_") {
		t.Errorf("hata metni parametre içeriyor: %v", err)
	}
	if !strings.Contains(err.Error(), "clickhouse: Post") || !strings.Contains(err.Error(), "connect") {
		t.Errorf("hata metni işlem ve nedeni içermeli: %v", err)
	}
}
