package alerts

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testdb"
)

type sent struct {
	key      string
	resolved bool
}

type fakeNotifier struct {
	mu   sync.Mutex
	sent []sent
	err  error
}

func (f *fakeNotifier) NotifyAlert(_ context.Context, a store.Alert, resolved bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, sent{a.Key, resolved})
	return nil
}

func (f *fakeNotifier) take() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sent
	f.sent = nil
	return s
}

func TestEngine(t *testing.T) {
	ctx := context.Background()
	st := store.New(testdb.New(t))
	var conds []Condition
	var checkErr error
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	n := &fakeNotifier{}
	e := &Engine{Store: st, Notifier: n, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now }, MailRetry: time.Minute,
		Checks: []Check{{Name: "test", Kinds: []string{"node_down", "emergency"}, Run: func(context.Context, time.Time) ([]Condition, error) {
			return conds, checkErr
		}}}}
	tick := func(want ...sent) {
		t.Helper()
		now = now.Add(30 * time.Second)
		e.Tick(ctx)
		if got := n.take(); !slices.Equal(got, want) {
			t.Fatalf("gönderilen %v, beklenen %v", got, want)
		}
	}
	down := Condition{Key: "node_down:dns1", Kind: "node_down", Severity: Critical, Title: "dns1 koptu"}

	tick()
	conds = []Condition{down}
	tick(sent{"node_down:dns1", false})
	tick() // sürüyor: tekrar gönderilmez
	checkErr = errors.New("denetim çalışmadı")
	conds = nil
	tick() // denetim hatası: düzelmiş sayılmaz
	checkErr = nil
	tick(sent{"node_down:dns1", true})
	tick()

	// Gönderim başarısızsa MailRetry sonra yeniden denenir.
	n.err = errors.New("SMTP yok")
	conds = []Condition{down}
	tick()
	n.err = nil
	tick() // 30 sn < MailRetry
	tick(sent{"node_down:dns1", false})
	// Bildirilmeden düzelen uyarının "düzeldi" e-postası gönderilmez.
	conds = []Condition{down, {Key: "node_down:dns2", Kind: "node_down", Title: "dns2 koptu"}}
	n.err = ErrDisabled
	tick()
	conds = []Condition{down}
	n.err = nil
	tick()

	// Tek seferlik olay bir kez bildirilir; sonraki raporlarda tekrar görünse de gönderilmez.
	ep := Condition{Key: "emergency:dns1:1700000000", Kind: "emergency", Title: "acil durum", OneShot: true}
	conds = []Condition{down, ep}
	tick(sent{ep.Key, false})
	tick()
	conds = []Condition{down}
	tick()

	al, err := st.ListAlerts(ctx, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	open := 0
	for _, a := range al {
		if a.ResolvedAt == nil {
			open++
		}
	}
	if open != 1 || len(al) != 3 {
		t.Fatalf("uyarılar: %d açık, %d toplam: %+v", open, len(al), al)
	}
}
