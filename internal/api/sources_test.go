package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testdb"
)

type fakeUpdater struct{ triggered int }

func (f *fakeUpdater) Trigger() { f.triggered++ }
func (f *fakeUpdater) Approve(context.Context, store.Actor, uint32) (*store.Source, error) {
	return nil, nil
}

// "Şimdi güncelle" 202 ile JSON gövde döner (panel cevabı JSON olarak okur).
func TestRefreshSourceJSON(t *testing.T) {
	ctx := context.Background()
	st := store.New(testdb.New(t))
	srcs, err := st.ListSources(ctx)
	if err != nil || len(srcs) == 0 {
		t.Fatalf("kaynaklar: %v %v", srcs, err)
	}
	up := &fakeUpdater{}
	s := &Server{Store: st, Updater: up, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	req := httptest.NewRequest("POST", "/api/v1/sources/x/refresh", nil)
	req.SetPathValue("id", strconv.Itoa(int(srcs[0].ID)))
	req = req.WithContext(context.WithValue(req.Context(), ctxKey{}, store.Actor{Name: "test"}))
	rec := httptest.NewRecorder()
	s.refreshSource(rec, req)
	var body map[string]string
	if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body["status"] != "queued" || up.triggered != 1 {
		t.Errorf("%d %q tetik=%d", rec.Code, rec.Body.String(), up.triggered)
	}
}
