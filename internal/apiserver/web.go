package apiserver

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/a1is3n/adfilter/internal/addir"
	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/authz"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/webauth"
	"github.com/a1is3n/adfilter/internal/webui"
)

// setupWeb web girişini, arayüzü ve rol gruplarını bağlar. Kerberos/LDAP
// yapılandırılmamışsa web girişi kapalıdır; API'ye yalnızca yönetici
// token'larıyla erişilir.
func (a *App) setupWeb(ctx context.Context, cfg *Config, log *slog.Logger) {
	cfg.Web.defaults()
	proxies, _ := cfg.TrustedProxies()
	wc := webauth.Config{AbsoluteTTL: cfg.Web.SessionTTL, IdleTTL: cfg.Web.IdleTimeout,
		MaxUserFailures: cfg.Web.MaxLoginFailures, MaxIPFailures: cfg.Web.MaxIPLoginFailures,
		FailureWindow: cfg.Web.LoginFailureWindow, AssumedThreshold: cfg.Web.AssumedLockoutThreshold,
		TrustedProxies: proxies, RecheckInterval: cfg.LDAP.GroupCacheTTL}
	a.Roles = newRoleResolver(cfg.Web.Roles)
	var (
		dir webauth.Directory
		ids webauth.Identities
		kr  webauth.Authenticator
	)
	if a.Directory != nil {
		dir = a.Directory
		a.API.Directory = a.Directory
	}
	if a.Identities != nil {
		ids = a.Identities
		a.API.Identities = a.Identities
		wc.RecheckInterval = a.Identities.GroupTTL()
	}
	if a.Acceptor != nil {
		kr = a.Acceptor
	}
	a.Web = webauth.New(wc, dir, ids, kr, a.Store, a.Roles.Get, log, a.Metrics)
	a.API.Web = a.Web
	a.API.Roles = a.Roles.View
	a.API.UI = webui.Handler(cfg.Web.Dir)
	a.goRun(func() { a.Web.Run(ctx) })
	if a.Directory == nil {
		log.Warn("LDAP yapılandırılmamış; web girişi kapalı, yalnızca yönetici token'ları kullanılabilir")
		return
	}
	a.goRun(func() { a.Roles.run(ctx, a.Directory, log) })
}

// roleResolver yapılandırmadaki rol gruplarını (ad veya SID) SID'lere
// çevirir. Ayarlardan değiştirilemez. Çözülemeyen adlar (DC'ye ulaşılamıyor
// veya grup yok) yetki vermez; dakikada bir yeniden denenir.
type roleResolver struct {
	cfg WebRoles

	mu         sync.RWMutex
	roles      authz.Roles
	unresolved []string
}

func newRoleResolver(cfg WebRoles) *roleResolver {
	r := &roleResolver{cfg: cfg}
	// SID olarak verilenler dizine sormadan hemen geçerlidir.
	r.roles, r.unresolved = resolveRoles(context.Background(), cfg, nil)
	return r
}

// Get webauth için güncel eşlemeyi döner.
func (r *roleResolver) Get(context.Context) (authz.Roles, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.roles, nil
}

// View arayüzde salt okunur gösterim içindir.
func (r *roleResolver) View() api.RolesView {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return api.RolesView{Roles: r.roles, Unresolved: slices.Clone(r.unresolved),
		Source: "yapılandırma (api.yaml web.roles veya ADFILTER_WEB_ADMINS / _VIEWERS / _LOG_VIEWERS)"}
}

type groupLookup interface {
	LookupGroup(ctx context.Context, name string) (sid, canonical string, err error)
	ResolveSIDs(ctx context.Context, sids []string) (map[string]string, error)
}

// resolveRoles girdileri çözer. dir nil ise yalnızca SID'ler kullanılır.
func resolveRoles(ctx context.Context, cfg WebRoles, dir groupLookup) (authz.Roles, []string) {
	var out authz.Roles
	var unresolved []string
	var sids []string
	for _, x := range []struct {
		in  []string
		dst *[]authz.RoleGroup
	}{{cfg.Admins, &out.Admins}, {cfg.Viewers, &out.Viewers}, {cfg.LogViewers, &out.LogViewers}} {
		*x.dst = []authz.RoleGroup{}
		for _, e := range x.in {
			if sid := policy.NormalizeSID(e); policy.ValidSID(sid) {
				*x.dst = append(*x.dst, authz.RoleGroup{SID: sid})
				sids = append(sids, sid)
				continue
			}
			if dir == nil {
				unresolved = append(unresolved, e)
				continue
			}
			lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			sid, name, err := dir.LookupGroup(lctx, e)
			cancel()
			if err != nil {
				unresolved = append(unresolved, e)
				continue
			}
			*x.dst = append(*x.dst, authz.RoleGroup{SID: sid, Name: name})
		}
	}
	if dir != nil && len(sids) > 0 {
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		names, err := dir.ResolveSIDs(lctx, sids)
		cancel()
		if err == nil {
			for _, list := range []*[]authz.RoleGroup{&out.Admins, &out.Viewers, &out.LogViewers} {
				for i := range *list {
					if (*list)[i].Name == "" {
						(*list)[i].Name = names[(*list)[i].SID]
					}
				}
			}
		}
	}
	return out, unresolved
}

func (r *roleResolver) run(ctx context.Context, dir *addir.Dir, log *slog.Logger) {
	for {
		roles, unresolved := resolveRoles(ctx, r.cfg, dir)
		r.mu.Lock()
		changed := !rolesEqual(r.roles, roles) || !slices.Equal(r.unresolved, unresolved)
		r.roles, r.unresolved = roles, unresolved
		r.mu.Unlock()
		if changed || len(unresolved) == 0 {
			if len(unresolved) > 0 {
				log.Warn("bazı web rol grupları çözülemedi; bu gruplar yetki vermez, dakikada bir yeniden denenecek",
					"unresolved", unresolved)
			} else {
				log.Info("web arayüzü rol grupları", "admins", roles.Admins, "viewers", roles.Viewers, "log_viewers", roles.LogViewers)
			}
		}
		if len(unresolved) == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

func rolesEqual(a, b authz.Roles) bool {
	return slices.Equal(a.Admins, b.Admins) && slices.Equal(a.Viewers, b.Viewers) && slices.Equal(a.LogViewers, b.LogViewers)
}
