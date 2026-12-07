// Package identity, doğrulanmış bir kullanıcı adından oturumda kullanılacak
// kimliği (SID ve iç içe güvenlik grupları) üretir. LDAP sonuçları kullanıcı
// başına GroupTTL, SID→ad eşlemeleri SIDTTL süre cache'lenir. Dizine
// ulaşılamazsa son bilinen gruplar (bellekte veya PostgreSQL'de) StaleMax
// süresine kadar kullanılır; bu durum metrik ve loglarda görünür.
package identity

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"

	"github.com/a1is3n/adfilter/internal/addir"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/trace"
)

// Hatalar: heartbeat bunları 403 olarak döner.
var (
	ErrUnknownUser = errors.New("kullanıcı dizinde yok")
	ErrDisabled    = errors.New("kullanıcı hesabı devre dışı")
)

// Directory LDAP dizinidir (addir.Dir).
type Directory interface {
	Lookup(ctx context.Context, username string) (addir.User, error)
	ResolveSIDs(ctx context.Context, sids []string) (map[string]string, error)
}

// Persist son bilinen kimliklerin kalıcı deposudur (store.Store).
type Persist interface {
	SaveDirectoryUser(ctx context.Context, u store.DirectoryUser) error
	GetDirectoryUser(ctx context.Context, username string) (store.DirectoryUser, error)
}

// Identity oturuma yazılacak kimliktir.
type Identity struct {
	Username  string // sAMAccountName
	SID       string
	Groups    []policy.Group
	FetchedAt time.Time // bilgilerin dizinden okunduğu an
	// Stale, dizine ulaşılamadığı için son bilinen bilgilerin kullanıldığını
	// belirtir.
	Stale bool
	// GroupsUnknown, son bilinen bilgi de olmadığı (veya StaleMax'tan eski
	// olduğu) için oturumun grupsuz açıldığını belirtir: yalnızca kullanıcı
	// adıyla eşleşen kurallar ve ağ kuralları uygulanır.
	GroupsUnknown bool
}

// Config çözümleyici ayarlarıdır.
type Config struct {
	GroupTTL time.Duration // varsayılan 10 dk
	SIDTTL   time.Duration // varsayılan 1 saat
	StaleMax time.Duration // varsayılan 24 saat
}

type entry struct {
	id      Identity
	checked time.Time // son başarılı dizin sorgusu
}

type sidName struct {
	name    string
	fetched time.Time
}

// Resolver eşzamanlı kullanım için güvenlidir.
type Resolver struct {
	dir     Directory
	persist Persist
	cfg     Config
	log     *slog.Logger
	now     func() time.Time
	sf      singleflight.Group

	mu     sync.Mutex
	users  map[string]entry
	sids   map[string]sidName
	stale  map[string]int // şu an eski bilgiyle sürdürülen kullanıcılar: 1 son bilinen gruplar, 2 grupsuz
	up     bool
	upSeen bool

	mUp      prometheus.Gauge
	mStale   prometheus.Gauge
	mLookups *prometheus.CounterVec
}

// New çözümleyici döner. reg nil olabilir.
func New(dir Directory, persist Persist, cfg Config, log *slog.Logger, reg prometheus.Registerer) *Resolver {
	if cfg.GroupTTL <= 0 {
		cfg.GroupTTL = 10 * time.Minute
	}
	if cfg.SIDTTL <= 0 {
		cfg.SIDTTL = time.Hour
	}
	if cfg.StaleMax <= 0 {
		cfg.StaleMax = 24 * time.Hour
	}
	r := &Resolver{dir: dir, persist: persist, cfg: cfg, log: log, now: time.Now,
		users: map[string]entry{}, sids: map[string]sidName{}, stale: map[string]int{},
		mUp: prometheus.NewGauge(prometheus.GaugeOpts{Name: "adfilter_directory_up",
			Help: "Son LDAP sorgusu başarılıysa 1, dizine ulaşılamıyorsa 0."}),
		mStale: prometheus.NewGauge(prometheus.GaugeOpts{Name: "adfilter_directory_stale_users",
			Help: "LDAP'a ulaşılamadığı için son bilinen gruplarla sürdürülen kullanıcı sayısı."}),
		mLookups: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "adfilter_directory_lookups_total",
			Help: "Kullanıcı kimliği sorguları; result: cache, ok, stale, no_groups, not_found, disabled."}, []string{"result"}),
	}
	if reg != nil {
		reg.MustRegister(r.mUp, r.mStale, r.mLookups)
	}
	return r
}

// Lookup kullanıcının kimliğini döner.
func (r *Resolver) Lookup(ctx context.Context, username string) (Identity, error) {
	key := policy.NormalizeUser(username)
	if key == "" {
		return Identity{}, ErrUnknownUser
	}
	r.mu.Lock()
	e, ok := r.users[key]
	r.mu.Unlock()
	if ok && r.now().Sub(e.checked) < r.cfg.GroupTTL {
		r.mLookups.WithLabelValues("cache").Inc()
		return clone(e.id), nil
	}
	v, err, _ := r.sf.Do(key, func() (any, error) { return r.fetch(ctx, key) })
	if err != nil {
		return Identity{}, err
	}
	return clone(v.(Identity)), nil
}

// Fresh cache'e bakmadan dizine sorar (web girişi ve oturumun periyodik grup
// denetimi için). Dizine ulaşılamazsa Lookup gibi son bilinen bilgiye düşer.
func (r *Resolver) Fresh(ctx context.Context, username string) (Identity, error) {
	key := policy.NormalizeUser(username)
	if key == "" {
		return Identity{}, ErrUnknownUser
	}
	v, err, _ := r.sf.Do(key, func() (any, error) { return r.fetch(ctx, key) })
	if err != nil {
		return Identity{}, err
	}
	return clone(v.(Identity)), nil
}

// GroupTTL grup cache süresidir.
func (r *Resolver) GroupTTL() time.Duration { return r.cfg.GroupTTL }

func clone(id Identity) Identity {
	id.Groups = slices.Clone(id.Groups)
	return id
}

func (r *Resolver) fetch(ctx context.Context, key string) (Identity, error) {
	// Heartbeat isteği iptal edilse bile sorgu tamamlansın; singleflight ile
	// bekleyen diğer istekler de bu sonucu kullanır.
	ctx = context.WithoutCancel(ctx)
	u, err := r.dir.Lookup(ctx, key)
	switch {
	case errors.Is(err, addir.ErrNotFound):
		r.setUp(true)
		r.forget(key)
		r.mLookups.WithLabelValues("not_found").Inc()
		return Identity{}, ErrUnknownUser
	case err != nil:
		r.setUp(false)
		return r.fallback(ctx, key, err), nil
	}
	r.setUp(true)
	if u.Disabled {
		r.forget(key)
		r.mLookups.WithLabelValues("disabled").Inc()
		return Identity{}, ErrDisabled
	}
	now := r.now()
	id := Identity{Username: u.Username, SID: u.SID, FetchedAt: now}
	names := r.names(ctx, u.GroupSIDs)
	for _, sid := range u.GroupSIDs {
		id.Groups = append(id.Groups, policy.Group{SID: sid, Name: names[sid]})
	}

	r.mu.Lock()
	r.users[key] = entry{id: id, checked: now}
	if r.stale[key] > 0 {
		delete(r.stale, key)
		r.mStale.Set(float64(len(r.stale)))
	}
	r.mu.Unlock()
	if r.persist != nil {
		defer trace.Since(ctx, "db_directory_user", time.Now())
		if err := r.persist.SaveDirectoryUser(ctx, store.DirectoryUser{Username: key, UserSID: id.SID,
			Groups: id.Groups, FetchedAt: now}); err != nil {
			r.log.Warn("son bilinen kimlik kaydedilemedi", "user", key, "err", err)
		}
	}
	r.mLookups.WithLabelValues("ok").Inc()
	return id, nil
}

// names grup SID'lerinin adlarını cache'ten veya dizinden döner. Dizine
// ulaşılamazsa süresi geçmiş cache kayıtları, o da yoksa boş ad kullanılır;
// kurallar asıl olarak SID ile eşleştiğinden bu kabul edilebilir.
func (r *Resolver) names(ctx context.Context, sids []string) map[string]string {
	now := r.now()
	out := make(map[string]string, len(sids))
	var missing []string
	r.mu.Lock()
	for _, s := range sids {
		n, ok := r.sids[s]
		if ok {
			out[s] = n.name
		}
		if !ok || now.Sub(n.fetched) >= r.cfg.SIDTTL {
			missing = append(missing, s)
		}
	}
	r.mu.Unlock()
	if len(missing) == 0 {
		return out
	}
	got, err := r.dir.ResolveSIDs(ctx, missing)
	if err != nil {
		r.log.Warn("grup adları çözülemedi; SID'ler cache'teki veya boş adlarla kullanılıyor", "err", err)
		return out
	}
	r.mu.Lock()
	for _, s := range missing {
		// Dizinde bulunamayan SID'ler (ör. silinmiş grup) boş adla cache'lenir.
		r.sids[s] = sidName{name: got[s], fetched: now}
		out[s] = got[s]
	}
	r.mu.Unlock()
	return out
}

// fallback dizine ulaşılamadığında son bilinen kimliği döner.
func (r *Resolver) fallback(ctx context.Context, key string, cause error) Identity {
	now := r.now()
	r.mu.Lock()
	e, ok := r.users[key]
	r.mu.Unlock()
	var id Identity
	if ok && now.Sub(e.id.FetchedAt) < r.cfg.StaleMax {
		id = clone(e.id)
	} else if r.persist != nil {
		if du, err := r.persist.GetDirectoryUser(ctx, key); err == nil && now.Sub(du.FetchedAt) < r.cfg.StaleMax {
			id = Identity{Username: du.Username, SID: du.UserSID, Groups: du.Groups, FetchedAt: du.FetchedAt}
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			r.log.Warn("son bilinen kimlik okunamadı", "user", key, "err", err)
		}
	}
	id.Stale = true
	result := "stale"
	if id.FetchedAt.IsZero() {
		id = Identity{Username: key, Stale: true, GroupsUnknown: true}
		result = "no_groups"
	}
	r.mLookups.WithLabelValues(result).Inc()

	level := 1
	if id.GroupsUnknown {
		level = 2
	}
	r.mu.Lock()
	worse := r.stale[key] < level // kullanıcı başına durum kötüleştiğinde bir kez logla
	r.stale[key] = max(r.stale[key], level)
	r.mStale.Set(float64(len(r.stale)))
	r.mu.Unlock()
	if worse {
		if id.GroupsUnknown {
			r.log.Error("LDAP'a ulaşılamıyor ve kullanıcının son bilinen grupları yok (veya çok eski); oturum grupsuz açılıyor",
				"user", key, "stale_max", r.cfg.StaleMax, "err", cause)
		} else {
			r.log.Warn("LDAP'a ulaşılamıyor; kullanıcı son bilinen gruplarla sürdürülüyor",
				"user", key, "groups_age", now.Sub(id.FetchedAt).Round(time.Second), "stale_max", r.cfg.StaleMax, "err", cause)
		}
	}
	return id
}

func (r *Resolver) forget(key string) {
	r.mu.Lock()
	delete(r.users, key)
	if r.stale[key] > 0 {
		delete(r.stale, key)
		r.mStale.Set(float64(len(r.stale)))
	}
	r.mu.Unlock()
}

func (r *Resolver) setUp(up bool) {
	r.mu.Lock()
	// İlk gözlemde yalnızca erişim yoksa logla; sonra her geçişte.
	changed := (r.upSeen && r.up != up) || (!r.upSeen && !up)
	r.up, r.upSeen = up, true
	r.mu.Unlock()
	if up {
		r.mUp.Set(1)
	} else {
		r.mUp.Set(0)
	}
	if !changed {
		return
	}
	if up {
		r.log.Info("LDAP dizinine erişim var")
	} else {
		r.log.Error("LDAP dizinine ulaşılamıyor; oturumlar son bilinen gruplarla sürdürülecek", "stale_max", r.cfg.StaleMax)
	}
}

// Up son dizin sorgusunun başarılı olup olmadığını döner (henüz sorgu yoksa
// false, false).
func (r *Resolver) Up() (up, known bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.up, r.upSeen
}
