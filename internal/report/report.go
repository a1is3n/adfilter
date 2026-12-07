// Package report, saatlik özet tablolarından CSV raporları ve zamanlanmış
// e-posta özetini üretir.
//
// CSV'ler Türkçe Excel'in doğrudan açabileceği biçimdedir: UTF-8 BOM, ";"
// ayırıcı ve ondalık virgül.
package report

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/mail"
)

// Source özet sorgularıdır (*logdb.DB).
type Source interface {
	Totals(ctx context.Context, r logdb.Range) (logdb.Totals, error)
	Categories(ctx context.Context, r logdb.Range) ([]logdb.CategoryCount, error)
	TopBlocked(ctx context.Context, r logdb.Range, limit int) ([]logdb.DomainCount, error)
	Groups(ctx context.Context, r logdb.Range) ([]logdb.GroupCount, error)
	Users(ctx context.Context, r logdb.Range, limit int) ([]logdb.UserCount, error)
}

// Rapor türleri. Users kişisel veri içerir (logs yetkisi, audit).
const (
	KindCategories = "categories"
	KindGroups     = "groups"
	KindDomains    = "domains"
	KindUsers      = "users"
)

// Kinds geçerli rapor türleridir.
var Kinds = []string{KindCategories, KindGroups, KindDomains, KindUsers}

// Title rapor türünün Türkçe adıdır.
func Title(kind string) string {
	switch kind {
	case KindCategories:
		return "Kategori raporu"
	case KindGroups:
		return "Grup raporu"
	case KindDomains:
		return "Engellenen domainler"
	case KindUsers:
		return "Kullanıcı raporu"
	}
	return kind
}

// Rows bir raporun satırlarıdır (JSON için); CSV başlıklarıyla aynı sırada.
type Table struct {
	Kind   string     `json:"kind"`
	Header []string   `json:"header"`
	Rows   [][]string `json:"rows"`
	// Raw satırlar (arayüz için tipli; CSV'de kullanılmaz).
	Raw any `json:"items"`
}

// Name bir kullanıcı adının rapordaki gösterimidir. RADIUS kişisinde Shown
// maskeli ad ("*******1234"), Display ad soyad, Person kişi numarasıdır;
// diğer kullanıcılarda Shown kullanıcı adının kendisidir.
type Name struct {
	Shown   string
	Display string
	Person  int64
}

// Names kullanıcı adlarının gösterimlerini çözer; haritada olmayan ad aynen
// gösterilir.
type Names func(ctx context.Context, usernames []string) (map[string]Name, error)

// Options kullanıcı raporunun gösterimidir.
type Options struct {
	// Names nil değilse RADIUS kişileri "Ad Soyad (*******1234)" olarak
	// yazılır.
	Names Names
	// Full: tam kullanıcı adı ve ayrı "Ad Soyad" sütunu (logs yetkisiyle CSV
	// indirme). E-posta ve ekran için false.
	Full bool
}

// Build bir rapor tablosu üretir. limit domainler ve kullanıcılar içindir
// (0 => domainlerde 1000, kullanıcılarda hepsi).
func Build(ctx context.Context, src Source, kind string, r logdb.Range, limit int, o Options) (*Table, error) {
	t := &Table{Kind: kind}
	switch kind {
	case KindCategories:
		rows, err := src.Categories(ctx, r)
		if err != nil {
			return nil, err
		}
		t.Header = []string{"Kategori", "Engellenen sorgu", "Kullanıcı sayısı", "İstemci sayısı"}
		for _, x := range rows {
			t.Rows = append(t.Rows, []string{x.Category, u(x.Blocked), u(x.Users), u(x.Clients)})
		}
		t.Raw = nonNil(rows)
	case KindGroups:
		rows, err := src.Groups(ctx, r)
		if err != nil {
			return nil, err
		}
		t.Header = []string{"Grup", "Toplam sorgu", "Engellenen", "Engel oranı (%)", "Kullanıcı sayısı", "En çok engellenen kategori"}
		for _, x := range rows {
			g := x.Group
			if g == "" {
				g = "(grup kuralı yok)"
			}
			t.Rows = append(t.Rows, []string{g, u(x.Queries), u(x.Blocked), pct(x.BlockedPct), u(x.Users), x.TopCategory})
		}
		t.Raw = nonNil(rows)
	case KindDomains:
		if limit <= 0 {
			limit = 1000
		}
		rows, err := src.TopBlocked(ctx, r, limit)
		if err != nil {
			return nil, err
		}
		t.Header = []string{"Domain", "Kategori", "Engellenen sorgu", "Kullanıcı sayısı", "İstemci sayısı"}
		for _, x := range rows {
			t.Rows = append(t.Rows, []string{x.Domain, x.Category, u(x.Blocked), u(x.Users), u(x.Clients)})
		}
		t.Raw = nonNil(rows)
	case KindUsers:
		rows, err := src.Users(ctx, r, limit)
		if err != nil {
			return nil, err
		}
		names := map[string]Name{}
		if o.Names != nil {
			us := make([]string, len(rows))
			for i := range rows {
				us[i] = rows[i].Username
			}
			if names, err = o.Names(ctx, us); err != nil {
				return nil, err
			}
		}
		t.Header = []string{"Kullanıcı", "Grup", "Toplam sorgu", "Engellenen", "Engel oranı (%)", "IP sayısı", "En çok engellenen kategori"}
		if o.Full {
			t.Header = slices.Insert(t.Header, 1, "Ad Soyad")
		}
		for i := range rows {
			x := &rows[i]
			user := x.Username
			if n, ok := names[x.Username]; ok {
				switch {
				case o.Full:
				case n.Display != "":
					user = n.Display + " (" + n.Shown + ")"
				default:
					user = n.Shown
				}
				if !o.Full {
					x.Username = n.Shown
				}
				x.DisplayName, x.Person = n.Display, n.Person
			}
			row := []string{user, x.Group, u(x.Queries), u(x.Blocked), pct(x.BlockedPct), u(x.Clients), x.TopCategory}
			if o.Full {
				row = slices.Insert(row, 1, x.DisplayName)
			}
			t.Rows = append(t.Rows, row)
		}
		t.Raw = nonNil(rows)
	default:
		return nil, fmt.Errorf("bilinmeyen rapor türü %q", kind)
	}
	return t, nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func u(n uint64) string { return strconv.FormatUint(n, 10) }

func pct(f float64) string { return strings.Replace(strconv.FormatFloat(f, 'f', 2, 64), ".", ",", 1) }

// CSV tabloyu Excel uyumlu CSV'ye çevirir.
func (t *Table) CSV() []byte {
	var b bytes.Buffer
	b.WriteString("\uFEFF")
	w := csv.NewWriter(&b)
	w.Comma = ';'
	w.UseCRLF = true
	w.Write(t.Header)
	for _, r := range t.Rows {
		w.Write(sanitize(r))
	}
	w.Flush()
	return b.Bytes()
}

// sanitize hücreleri CSV formül enjeksiyonuna karşı korur (=, +, -, @ ile
// başlayan değerler; ör. kullanıcı adı veya domain).
func sanitize(r []string) []string {
	out := make([]string, len(r))
	for i, c := range r {
		if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
			c = "'" + c
		}
		out[i] = c
	}
	return out
}

// FileName raporun indirme adıdır: adfilter-<tür>-<başlangıç>-<bitiş>.csv
func FileName(kind string, r logdb.Range) string {
	loc := r.TZ
	if loc == nil {
		loc = time.UTC
	}
	return fmt.Sprintf("adfilter-%s-%s-%s.csv", kind, r.From.In(loc).Format("20060102"), r.To.In(loc).Format("20060102"))
}

// SummaryOptions e-posta özetinin içeriğidir.
type SummaryOptions struct {
	Title        string // ör. "Haftalık DNS filtre raporu"
	TopN         int
	IncludeUsers bool // kullanıcı raporu eklenir (kişisel veri)
	PanelURL     string
	// Names RADIUS kişilerini maskeli gösterir (e-postada tam kullanıcı adı
	// gitmez).
	Names Names
}

// Summary e-posta özetini (düz metin gövde ve CSV ekleri) üretir.
func Summary(ctx context.Context, src Source, r logdb.Range, o SummaryOptions) (string, []mail.Attachment, error) {
	if o.TopN <= 0 {
		o.TopN = 20
	}
	loc := r.TZ
	if loc == nil {
		loc = time.UTC
	}
	tot, err := src.Totals(ctx, r)
	if err != nil {
		return "", nil, err
	}
	kinds := []string{KindCategories, KindGroups, KindDomains}
	if o.IncludeUsers {
		kinds = append(kinds, KindUsers)
	}
	tables := map[string]*Table{}
	var atts []mail.Attachment
	for _, k := range kinds {
		t, err := Build(ctx, src, k, r, 0, Options{Names: o.Names})
		if err != nil {
			return "", nil, err
		}
		tables[k] = t
		atts = append(atts, mail.Attachment{Name: FileName(k, r), ContentType: "text/csv; charset=utf-8", Data: t.CSV()})
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", o.Title)
	fmt.Fprintf(&b, "Dönem: %s - %s\n\n", r.From.In(loc).Format("02.01.2006 15:04"), r.To.In(loc).Format("02.01.2006 15:04"))
	rate := 0.0
	if tot.Queries > 0 {
		rate = 100 * float64(tot.Blocked) / float64(tot.Queries)
	}
	fmt.Fprintf(&b, "Toplam sorgu:       %s\n", group(tot.Queries))
	fmt.Fprintf(&b, "Engellenen:         %s (%%%s)\n", group(tot.Blocked), pct(rate))
	fmt.Fprintf(&b, "Kullanıcı sayısı:   %s\n", group(tot.Users))
	fmt.Fprintf(&b, "İstemci (IP) sayısı: %s\n", group(tot.Clients))
	fmt.Fprintf(&b, "Ortalama gecikme:   %s ms\n", pct(tot.AvgLatencyMS))
	section := func(title string, t *Table, cols []int) {
		fmt.Fprintf(&b, "\n%s\n%s\n", title, strings.Repeat("-", len([]rune(title))))
		if len(t.Rows) == 0 {
			b.WriteString("(kayıt yok)\n")
			return
		}
		for i, row := range t.Rows {
			if i == o.TopN {
				fmt.Fprintf(&b, "... ve %d satır daha (ekteki CSV'de)\n", len(t.Rows)-o.TopN)
				break
			}
			var parts []string
			for _, c := range cols {
				parts = append(parts, row[c])
			}
			fmt.Fprintf(&b, "%3d. %s\n", i+1, strings.Join(parts, "  |  "))
		}
	}
	section("Kategorilere göre engellenen sorgular", tables[KindCategories], []int{0, 1})
	section("Gruplara göre (toplam | engellenen | oran %)", tables[KindGroups], []int{0, 1, 2, 3})
	section("En çok engellenen domainler", tables[KindDomains], []int{0, 1, 2})
	if o.IncludeUsers {
		section("Kullanıcılara göre (toplam | engellenen | oran %)", tables[KindUsers], []int{0, 2, 3, 4})
	}
	b.WriteString("\nAyrıntılar ekteki CSV dosyalarındadır.")
	if !o.IncludeUsers {
		b.WriteString(" Bu rapor kullanıcı adı içermez.")
	}
	b.WriteString("\n")
	if o.PanelURL != "" {
		fmt.Fprintf(&b, "Panel: %s\n", o.PanelURL)
	}
	return b.String(), atts, nil
}

// group sayıyı binlik noktalarla yazar (1.234.567).
func group(n uint64) string {
	s := strconv.FormatUint(n, 10)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte('.')
		}
		b.WriteRune(c)
	}
	return b.String()
}
