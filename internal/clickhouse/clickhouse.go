// Package clickhouse, ClickHouse'un TLS'li HTTP arayüzü için küçük bir
// istemcidir. DNS düğümleri sorgu loglarını (gzip'li JSONEachRow) buradan
// yazar; API şemayı kurar ve logları parametreli sorgularla okur.
//
// Native protokol yerine HTTP seçildi: bağımlılık gerektirmez, gönderilecek
// gövde (gzip'li satırlar) diskteki tampona aynen yazılabilir ve sorgu
// parametreleri ({ad:Tip}) sunucu tarafında bağlanır.
package clickhouse

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Database adfilter tablolarının bulunduğu veritabanıdır.
const Database = "adfilter"

// Config istemci ayarlarıdır.
type Config struct {
	URL      string // https://clickhouse:9443
	User     string
	Password string
	// CAFile sunucu sertifikasını imzalayan CA; boşsa sistem kökleri.
	CAFile  string
	Timeout time.Duration // istek başına; varsayılan 30s
}

// Client bir ClickHouse HTTP istemcisidir. Eşzamanlı kullanılabilir.
type Client struct {
	base     *url.URL
	user     string
	password string
	database string // boş değilse sorguların varsayılan veritabanı
	http     *http.Client
}

// WithDatabase, sorgularda nitelenmemiş tablo adlarını db'de arayan bir kopya döner.
func (c *Client) WithDatabase(db string) *Client {
	cc := *c
	cc.database = db
	return &cc
}

// New istemciyi oluşturur. Bağlantı kurulmaz.
func New(c Config) (*Client, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("clickhouse adresi %q geçersiz", c.URL)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("clickhouse adresi %q: yalnızca https desteklenir", c.URL)
	}
	if c.User == "" || c.Password == "" {
		return nil, errors.New("clickhouse kullanıcı adı ve parolası gerekli")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: PEM sertifika bulunamadı", c.CAFile)
		}
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	tr := &http.Transport{TLSClientConfig: tc, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: c.Timeout}
	return &Client{base: u, user: c.User, password: c.Password,
		http: &http.Client{Transport: tr, Timeout: c.Timeout}}, nil
}

// ReadPassword parola dosyasını okur (sondaki satır sonu atılır).
func ReadPassword(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	p := strings.TrimSpace(string(b))
	if p == "" {
		return "", fmt.Errorf("%s boş", path)
	}
	return p, nil
}

// Error ClickHouse'un döndürdüğü hatadır.
type Error struct {
	Status int // HTTP durum kodu
	Code   int // ClickHouse hata kodu (bilinmiyorsa 0)
	Msg    string
}

func (e *Error) Error() string {
	if e.Code != 0 {
		return fmt.Sprintf("clickhouse: kod %d: %s", e.Code, e.Msg)
	}
	return fmt.Sprintf("clickhouse: HTTP %d: %s", e.Status, e.Msg)
}

// ClickHouse hata kodları (src/Common/ErrorCodes.cpp).
const (
	codeCannotParseText           = 6
	codeCannotParseInputAssertion = 27
	codeCannotParseDateTime       = 41
	codeTypeMismatch              = 53
	codeIncorrectData             = 117
	codeCannotParseIPv6           = 442
	codeCannotParseUUID           = 376
	codeCannotReadAllData         = 33
	codeIncorrectNumberOfColumns  = 70
)

// Rejected, hatanın gönderilen verinin kendisinden kaynaklandığını, yani
// aynı gövdeyle yeniden denemenin işe yaramayacağını belirtir. Bağlantı,
// kimlik doğrulama, yetki ve tablo yok hataları yeniden denenebilir sayılır
// (yapılandırma veya şema sonradan düzelebilir).
func Rejected(err error) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code {
	case codeCannotParseText, codeCannotParseInputAssertion, codeCannotParseDateTime, codeTypeMismatch,
		codeIncorrectData, codeCannotParseIPv6, codeCannotParseUUID, codeCannotReadAllData, codeIncorrectNumberOfColumns:
		return true
	}
	return false
}

// Params sorgu parametreleridir: sorgudaki {ad:Tip} yer tutucularına sunucu
// tarafında bağlanır.
type Params map[string]string

// Settings sorguya özel ClickHouse ayarlarıdır.
type Settings map[string]string

func (c *Client) endpoint(query string, p Params, s Settings) string {
	v := url.Values{}
	v.Set("query", query)
	if c.database != "" {
		v.Set("database", c.database)
	}
	for k, val := range p {
		v.Set("param_"+k, val)
	}
	for k, val := range s {
		v.Set(k, val)
	}
	u := *c.base
	u.Path = "/"
	u.RawQuery = v.Encode()
	return u.String()
}

func (c *Client) do(ctx context.Context, query string, p Params, s Settings, body io.Reader, gzipped bool) (*http.Response, error) {
	if body == nil {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(query, p, s), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ClickHouse-User", c.user)
	req.Header.Set("X-ClickHouse-Key", c.password)
	if gzipped {
		req.Header.Set("Content-Encoding", "gzip")
	}
	res, err := c.http.Do(req)
	if err != nil {
		// *url.Error tam URL'yi (sorgu parametrelerini) içerir; loglara
		// parametre (ör. aranan kullanıcı adları) gitmesin.
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, fmt.Errorf("clickhouse: %s %s: %w", ue.Op, c.base.Host, ue.Err)
		}
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		defer res.Body.Close()
		return nil, readError(res)
	}
	return res, nil
}

func readError(res *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	e := &Error{Status: res.StatusCode, Msg: strings.TrimSpace(string(b))}
	e.Code, _ = strconv.Atoi(res.Header.Get("X-ClickHouse-Exception-Code"))
	if e.Code == 0 { // "Code: 60. DB::Exception: ..."
		if rest, ok := strings.CutPrefix(e.Msg, "Code: "); ok {
			if i := strings.IndexByte(rest, '.'); i > 0 {
				e.Code, _ = strconv.Atoi(rest[:i])
			}
		}
	}
	return e
}

// Exec gövdesiz bir komut (DDL, ALTER) çalıştırır.
func (c *Client) Exec(ctx context.Context, query string, p Params) error {
	res, err := c.do(ctx, query, p, nil, nil, false)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, res.Body)
	return res.Body.Close()
}

// Insert gzip ile sıkıştırılmış JSONEachRow gövdesini table'a yazar. token
// boş değilse insert_deduplication_token olarak verilir: aynı token'la
// yeniden gönderilen blok (cevap kaybolup tekrar denenirse) iki kez yazılmaz.
func (c *Client) Insert(ctx context.Context, table, token string, gz []byte) error {
	s := Settings{
		// Toplama düğümde yapılıyor; sunucu tarafı async insert kapalı olmalı
		// ki hata anında dönsün ve tekilleştirme token'ı uygulansın.
		"async_insert":                     "0",
		"input_format_skip_unknown_fields": "1", // yeni düğüm, eski şema
		"date_time_input_format":           "best_effort",
		"insert_deduplicate":               "1",
		"insert_deduplication_token":       token,
	}
	if token == "" {
		delete(s, "insert_deduplication_token")
	}
	res, err := c.do(ctx, "INSERT INTO "+table+" FORMAT JSONEachRow", nil, s, bytes.NewReader(gz), true)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, res.Body)
	return res.Body.Close()
}

// Query bir SELECT çalıştırır ve sonucun her satırını (JSONEachRow) fn'e verir.
func (c *Client) Query(ctx context.Context, query string, p Params, fn func(row []byte) error) error {
	res, err := c.do(ctx, query+" FORMAT JSONEachRow", p, Settings{
		"readonly":                "2",
		"date_time_output_format": "iso",
		// Sayılar tırnaksız gelsin (UInt64 dahil).
		"output_format_json_quote_64bit_integers": "0",
	}, nil, false)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		// Sorgu yarıda hata verirse ClickHouse hata metnini gövdenin sonuna yazar.
		if bytes.HasPrefix(line, []byte("Code: ")) {
			return &Error{Status: http.StatusOK, Msg: string(line)}
		}
		if err := fn(line); err != nil {
			return err
		}
	}
	return sc.Err()
}

// QueryRows Query'nin her satırı T'ye çözdüğü biçimidir.
func QueryRows[T any](ctx context.Context, c *Client, query string, p Params) ([]T, error) {
	var out []T
	err := c.Query(ctx, query, p, func(row []byte) error {
		var v T
		if err := json.Unmarshal(row, &v); err != nil {
			return fmt.Errorf("clickhouse satırı çözülemedi: %w", err)
		}
		out = append(out, v)
		return nil
	})
	return out, err
}

// Ping sunucuya erişimi ve kimlik bilgilerini denetler.
func (c *Client) Ping(ctx context.Context) error {
	return c.Query(ctx, "SELECT 1", nil, func([]byte) error { return nil })
}

// Export query'nin sonucunu format biçiminde (ör. Native) w'ye akıtır
// (yedekleme). Sorgu salt okunur çalışır.
func (c *Client) Export(ctx context.Context, query, format string, w io.Writer) (int64, error) {
	res, err := c.do(ctx, query+" FORMAT "+format, nil, Settings{"readonly": "2", "max_execution_time": "0"}, nil, false)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	return io.Copy(w, res.Body)
}

// Import r'deki format biçimli satırları table'a yazar (geri yükleme).
// gzipped true ise gövde gzip'lidir.
func (c *Client) Import(ctx context.Context, table, format string, r io.Reader, gzipped bool) error {
	res, err := c.do(ctx, "INSERT INTO "+table+" FORMAT "+format, nil, Settings{"async_insert": "0"}, r, gzipped)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, res.Body)
	return res.Body.Close()
}
