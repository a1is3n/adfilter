// Package config, statik YAML yapılandırmasını (API'siz mod: test, acil durum)
// okur, doğrular ve engine.Snapshot'a derler. Normal işletimde aynı Snapshot'ı
// gRPC durum stream'i üretecek.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

// File, YAML dosyasının şemasıdır.
type File struct {
	Timezone      string    `yaml:"timezone"`
	DefaultPolicy uint32    `yaml:"default_policy"`
	FilterFQDN    string    `yaml:"filter_fqdn"`
	BlockPage     BlockPage `yaml:"block_page"`
	BlockTTL      *uint32   `yaml:"block_ttl"`
	Exempt        Exempt    `yaml:"exempt"`
	SharedHosts   []string  `yaml:"shared_hosts"` // çok kullanıcılı IP/subnet'ler
	// Koşullu yönlendirmeler ve dış DNS sunucuları (adforward); acil durum
	// yapılandırmasında kullanılmaz.
	Forwarders []ForwarderDef `yaml:"forwarders"`
	Upstreams  []string       `yaml:"upstreams"`
	Policies   []PolicyDef    `yaml:"policies"`
	Categories []Category     `yaml:"categories"`
	Rules      []RuleDef      `yaml:"rules"`
	Sessions   []SessionDef   `yaml:"sessions"`
}

type ForwarderDef struct {
	Domain  string   `yaml:"domain"`
	Servers []string `yaml:"servers"`
}

type BlockPage struct {
	Host string `yaml:"host"`
	IPv4 string `yaml:"ipv4"`
	IPv6 string `yaml:"ipv6"`
}

type Exempt struct {
	Domains []string `yaml:"domains"` // nil => state.DefaultExempt
	Log     bool     `yaml:"log"`     // muaf sorgular loglansın mı (varsayılan: hayır)
}

type PolicyDef struct {
	ID                uint32   `yaml:"id"`
	Name              string   `yaml:"name"`
	BlockedCategories []string `yaml:"blocked_categories"`
	Whitelist         []string `yaml:"whitelist"`
	Blacklist         []string `yaml:"blacklist"`
	SafeSearch        bool     `yaml:"safesearch"`
	AllowlistOnly     bool     `yaml:"allowlist_only"` // yalnızca beyaz liste (varsayılan engel)
	BlockResponse     string   `yaml:"block_response"`
}

// Category, yerel dosyalardan ve/veya satır içi listeden yüklenen bir kategoridir.
// Dosya yolları yapılandırma dosyasının dizinine göredir.
type Category struct {
	Name    string   `yaml:"name"`
	Files   []string `yaml:"files"`
	Domains []string `yaml:"domains"`
	// Cached, DNS düğümünün kontrol düzleminden aynı adla son aldığı ve
	// diskte tuttuğu listeyi ekler (acil durum yapılandırması için). Liste
	// diskte yoksa kategori o listesiz derlenir; hata sayılmaz.
	Cached bool `yaml:"cached"`
	// BlockResponse kategori bazında engelleme cevabı; boş => politikadaki.
	BlockResponse string `yaml:"block_response"`
}

type RuleDef struct {
	ID       uint32               `yaml:"id"`
	Type     string               `yaml:"type"`
	Selector string               `yaml:"selector"`
	SID      string               `yaml:"sid"`
	Policy   uint32               `yaml:"policy"`
	Priority int                  `yaml:"priority"`
	Locked   bool                 `yaml:"locked"`
	Enabled  *bool                `yaml:"enabled"` // nil => true
	Schedule *policy.ScheduleText `yaml:"schedule"`
	Comment  string               `yaml:"comment"`
}

// SessionDef, test amaçlı statik oturumdur (süresi dolmaz).
type SessionDef struct {
	IP       string     `yaml:"ip"`
	Username string     `yaml:"username"`
	UserSID  string     `yaml:"user_sid"`
	Groups   []GroupDef `yaml:"groups"`
}

// GroupDef YAML'da "Muhasebe" veya {name: Muhasebe, sid: S-1-5-...} olarak yazılabilir.
type GroupDef struct {
	Name string `yaml:"name"`
	SID  string `yaml:"sid"`
}

func (g *GroupDef) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		g.Name = n.Value
		return nil
	}
	type plain GroupDef
	return n.Decode((*plain)(g))
}

// Parse YAML içeriğini bilinmeyen alanlara izin vermeden çözer.
func Parse(data []byte) (*File, error) {
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("YAML: %w", err)
	}
	return &f, nil
}

// CachedLists, kontrol düzleminden son alınan kategori listeleridir (DNS
// düğümünün diski). Liste yoksa fs.ErrNotExist döner.
type CachedLists interface {
	OpenCached(name string) (io.ReadCloser, error)
}

// CacheResult, cached kategorilerden hangilerinin listesinin bulunduğunu söyler.
type CacheResult struct {
	Loaded  []string
	Missing []string
}

// Load dosyayı okur ve Snapshot'a derler. Cached kategoriler listesiz derlenir.
func Load(path string) (*engine.Snapshot, error) {
	snap, _, err := LoadWithCache(path, nil)
	return snap, err
}

// LoadWithCache Load gibidir; cached kategorilerin listeleri lists'ten okunur
// (nil => hiçbiri). Bulunamayan veya okunamayan listeler CacheResult.Missing'e
// yazılır, yapılandırmayı geçersiz kılmaz.
func LoadWithCache(path string, lists CachedLists) (*engine.Snapshot, CacheResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, CacheResult{}, err
	}
	f, err := Parse(data)
	if err != nil {
		return nil, CacheResult{}, err
	}
	return f.build(filepath.Dir(path), lists)
}

// Build yapılandırmayı doğrular ve derler. baseDir kategori dosyaları içindir.
// Herhangi bir hata tüm yapılandırmayı geçersiz kılar.
func (f *File) Build(baseDir string) (*engine.Snapshot, error) {
	snap, _, err := f.build(baseDir, nil)
	return snap, err
}

func (f *File) build(baseDir string, lists CachedLists) (*engine.Snapshot, CacheResult, error) {
	var cr CacheResult
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	in := state.Input{Settings: state.Settings{
		DefaultPolicy: f.DefaultPolicy,
		Timezone:      f.Timezone,
		FilterFQDN:    f.FilterFQDN,
		BlockPageHost: f.BlockPage.Host,
		BlockPageIPv4: f.BlockPage.IPv4,
		BlockPageIPv6: f.BlockPage.IPv6,
		BlockTTL:      f.BlockTTL,
		ExemptDomains: f.Exempt.Domains,
		LogExempt:     f.Exempt.Log,
		SharedHosts:   f.SharedHosts,
		Upstreams:     f.Upstreams,
	}}
	for _, fd := range f.Forwarders {
		in.Settings.Forwarders = append(in.Settings.Forwarders, state.Forwarder{Domain: fd.Domain, Servers: fd.Servers})
	}

	// Kategoriler
	b := state.NewIndexBuilder()
	seenCat := map[string]bool{}
	for _, c := range f.Categories {
		key := strings.ToLower(strings.TrimSpace(c.Name))
		if seenCat[key] {
			fail("kategori %q birden fazla tanımlı", c.Name)
			continue
		}
		seenCat[key] = true
		id, err := b.Category(c.Name)
		if err != nil {
			fail("kategori %q: %v", c.Name, err)
			continue
		}
		for _, d := range c.Domains {
			n, ok := domain.ParseListEntry(d)
			if !ok {
				fail("kategori %q: geçersiz domain %q", c.Name, d)
				continue
			}
			b.Add(id, n)
		}
		for _, p := range c.Files {
			if !filepath.IsAbs(p) {
				p = filepath.Join(baseDir, p)
			}
			if err := readListFile(p, func(d string) { b.Add(id, d) }); err != nil {
				fail("kategori %q: %v", c.Name, err)
			}
		}
		if c.Cached {
			if err := readCached(lists, key, func(d string) { b.Add(id, d) }); err != nil {
				cr.Missing = append(cr.Missing, key)
			} else {
				cr.Loaded = append(cr.Loaded, key)
			}
		}
	}
	in.Index = b.Build()
	for _, c := range f.Categories {
		if c.BlockResponse != "" {
			if in.CategoryResponses == nil {
				in.CategoryResponses = map[string]filter.BlockResponse{}
			}
			in.CategoryResponses[strings.ToLower(strings.TrimSpace(c.Name))] = filter.BlockResponse(c.BlockResponse)
		}
	}

	for _, pd := range f.Policies {
		in.Policies = append(in.Policies, filter.Policy{
			ID: pd.ID, Name: pd.Name,
			BlockedCategories: pd.BlockedCategories,
			Whitelist:         pd.Whitelist,
			Blacklist:         pd.Blacklist,
			SafeSearch:        pd.SafeSearch,
			AllowlistOnly:     pd.AllowlistOnly,
			BlockResponse:     filter.BlockResponse(pd.BlockResponse),
		})
	}

	for _, rd := range f.Rules {
		r := policy.Rule{
			ID: rd.ID, SelectorType: policy.SelectorType(rd.Type), Selector: rd.Selector,
			SID: rd.SID, PolicyID: rd.Policy, Priority: rd.Priority, Locked: rd.Locked,
			Enabled: rd.Enabled == nil || *rd.Enabled, Comment: rd.Comment,
		}
		if rd.Schedule != nil {
			s, err := rd.Schedule.Parse()
			if err != nil {
				fail("kural %d: zamanlama: %v", rd.ID, err)
				continue
			}
			r.Schedule = s
		}
		in.Rules = append(in.Rules, r)
	}

	// Statik oturumlar süresiz geçerlidir.
	never := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, sd := range f.Sessions {
		ip, err := netip.ParseAddr(sd.IP)
		if err != nil {
			fail("oturum: geçersiz IP %q", sd.IP)
			continue
		}
		s := policy.Session{IP: ip, Username: sd.Username, UserSID: sd.UserSID,
			LastSeen: time.Now(), ExpiresAt: never}
		for _, g := range sd.Groups {
			s.Groups = append(s.Groups, policy.Group{Name: g.Name, SID: g.SID})
		}
		in.Sessions = append(in.Sessions, s)
	}

	snap, err := state.Build(in)
	if err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, cr, err
	}
	return snap, cr, nil
}

// readCached diskteki listeyi okur. Yarıda kalan okuma kategoriye kısmi liste
// eklemiş olabilir; yine de hata döner ve kategori eksik sayılır.
func readCached(lists CachedLists, name string, fn func(string)) error {
	if lists == nil {
		return fs.ErrNotExist
	}
	rc, err := lists.OpenCached(name)
	if err != nil {
		return err
	}
	defer rc.Close()
	return domain.ReadList(rc, fn)
}

func readListFile(path string, fn func(string)) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer fh.Close()
	if err := domain.ReadList(fh, fn); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
