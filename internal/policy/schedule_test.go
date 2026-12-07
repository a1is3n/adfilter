package policy

import (
	"strings"
	"testing"
	"time"
)

func TestScheduleActiveAt(t *testing.T) {
	ist, err := time.LoadLocation("Europe/Istanbul")
	if err != nil {
		t.Skip("tzdata yok:", err)
	}
	// 2026-10-16 Cuma
	at := func(d, h, m int) time.Time { return time.Date(2026, 10, d, h, m, 0, 0, ist) }
	fri := []time.Weekday{time.Friday}

	cases := []struct {
		name string
		s    *Schedule
		t    time.Time
		want bool
	}{
		{"nil her zaman", nil, at(16, 3, 0), true},
		{"tüm gün, gün listesi boş", &Schedule{}, at(16, 3, 0), true},
		{"tüm gün, yanlış gün", &Schedule{Days: fri}, at(15, 12, 0), false},
		{"pencere içi", &Schedule{Days: fri, Start: 540, End: 1080}, at(16, 9, 0), true},
		{"bitiş hariç", &Schedule{Days: fri, Start: 540, End: 1080}, at(16, 18, 0), false},
		{"başlangıç öncesi", &Schedule{Days: fri, Start: 540, End: 1080}, at(16, 8, 59), false},
		{"gece: başlangıç günü", &Schedule{Days: fri, Start: 1320, End: 360}, at(16, 23, 0), true},
		{"gece: ertesi sabah (Cumartesi, Cuma başladı)", &Schedule{Days: fri, Start: 1320, End: 360}, at(17, 5, 0), true},
		{"gece: Cuma sabahı (Perşembe başlamadı)", &Schedule{Days: fri, Start: 1320, End: 360}, at(16, 5, 0), false},
		{"gece: arada", &Schedule{Start: 1320, End: 360}, at(16, 12, 0), false},
		{"Pazar->Cumartesi sarma", &Schedule{Days: []time.Weekday{time.Saturday}, Start: 1320, End: 360}, at(18, 1, 0), true},
		{"UTC girdi yerel saate çevrilir", &Schedule{Start: 540, End: 600}, time.Date(2026, 10, 16, 6, 30, 0, 0, time.UTC), true},
	}
	for _, c := range cases {
		if got := c.s.ActiveAt(c.t, ist); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestScheduleValidate(t *testing.T) {
	bad := []*Schedule{{Start: -1}, {End: 1441}, {Days: []time.Weekday{7}}}
	for _, s := range bad {
		if s.Validate() == nil {
			t.Errorf("%+v geçersiz olmalı", s)
		}
	}
	if (&Schedule{Start: 0, End: 1440, Days: []time.Weekday{0, 6}}).Validate() != nil {
		t.Error("geçerli zamanlama reddedildi")
	}
}

func TestScheduleTextRoundTrip(t *testing.T) {
	in := &ScheduleText{Days: []string{"Mon", "çar", "cum"}, Start: "08:00", End: "24:00"}
	s, err := in.Parse()
	if err != nil {
		t.Fatal(err)
	}
	out := s.Text()
	if strings.Join(out.Days, ",") != "pzt,çar,cum" || out.Start != "08:00" || out.End != "24:00" {
		t.Fatalf("got %+v", out)
	}
	if def, _ := (&ScheduleText{}).Parse(); def.Start != 0 || def.End != 1440 {
		t.Fatalf("varsayılan tüm gün olmalı: %+v", def)
	}
	for _, bad := range []ScheduleText{{Days: []string{"xyz"}}, {Start: "9:00"}, {End: "24:30"}, {Start: "12:60"}} {
		if _, err := bad.Parse(); err == nil {
			t.Errorf("%+v geçersiz olmalı", bad)
		}
	}
	var nilS *Schedule
	if nilS.Text() != nil {
		t.Error("nil zamanlama nil metin dönmeli")
	}
}
