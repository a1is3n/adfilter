package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/a1is3n/adfilter/internal/addir"
	"github.com/a1is3n/adfilter/internal/authz"
	"github.com/a1is3n/adfilter/internal/identity"
)

// Directory AD dizinidir (*addir.Dir).
type Directory interface {
	LookupGroup(ctx context.Context, name string) (sid, canonical string, err error)
	Lookup(ctx context.Context, username string) (addir.User, error)
}

// Identities kullanıcı kimliği çözümleyicisidir (*identity.Resolver).
type Identities interface {
	Lookup(ctx context.Context, username string) (identity.Identity, error)
}

func (s *Server) directoryErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, addir.ErrNotFound), errors.Is(err, identity.ErrUnknownUser):
		writeErr(w, http.StatusNotFound, "dizinde bulunamadı")
	default:
		s.Log.Warn("dizin sorgusu başarısız", "err", err)
		writeErr(w, http.StatusServiceUnavailable, "dizine (DC) ulaşılamıyor")
	}
}

// lookupGroup: GET /api/v1/directory/groups?name=Muhasebe → {sid, name}
func (s *Server) lookupGroup(w http.ResponseWriter, r *http.Request) {
	if s.Directory == nil {
		writeErr(w, http.StatusServiceUnavailable, "LDAP yapılandırılmamış")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	sid, name, err := s.Directory.LookupGroup(ctx, r.URL.Query().Get("name"))
	if err != nil {
		s.directoryErr(w, err)
		return
	}
	writeJSON(w, 200, authz.RoleGroup{SID: sid, Name: name})
}

// lookupUser: GET /api/v1/directory/users?name=ahmet → {sid, name, disabled}
func (s *Server) lookupUser(w http.ResponseWriter, r *http.Request) {
	if s.Directory == nil {
		writeErr(w, http.StatusServiceUnavailable, "LDAP yapılandırılmamış")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	u, err := s.Directory.Lookup(ctx, r.URL.Query().Get("name"))
	if err != nil {
		s.directoryErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"sid": u.SID, "name": u.Username, "disabled": u.Disabled})
}

// RolesView web rol gruplarının salt okunur görünümüdür. Eşleme yalnızca
// yapılandırmadan değişir.
type RolesView struct {
	Roles      authz.Roles `json:"roles"`
	Unresolved []string    `json:"unresolved"` // dizinde bulunamayan adlar
	Source     string      `json:"source"`
}

// getRoles: GET /api/v1/web/roles
func (s *Server) getRoles(w http.ResponseWriter, r *http.Request) {
	if s.Roles == nil {
		writeJSON(w, 200, RolesView{Roles: authz.Roles{Admins: []authz.RoleGroup{}, Viewers: []authz.RoleGroup{},
			LogViewers: []authz.RoleGroup{}}, Unresolved: []string{}})
		return
	}
	v := s.Roles()
	if v.Unresolved == nil {
		v.Unresolved = []string{}
	}
	writeJSON(w, 200, v)
}
