package policy

import (
	"fmt"
	"strings"
	"time"
)

// Schedule bir kuralın etkin olduğu haftalık zaman penceresini tanımlar.
//
// Start ve End gece yarısından itibaren dakikadır (0..1440). Start == End tüm günü
// kapsar. Start > End gece yarısını aşan bir pencere tanımlar (ör. 22:00-06:00);
// bu durumda gün kontrolü pencerenin başladığı güne göre yapılır.
type Schedule struct {
	Days  []time.Weekday `json:"days,omitempty"` // boş => her gün
	Start int            `json:"start"`
	End   int            `json:"end"`
}

// Validate zamanlama alanlarını doğrular.
func (s *Schedule) Validate() error {
	if s.Start < 0 || s.Start > 1440 || s.End < 0 || s.End > 1440 {
		return fmt.Errorf("zamanlama saatleri 00:00-24:00 aralığında olmalı")
	}
	for _, d := range s.Days {
		if d < time.Sunday || d > time.Saturday {
			return fmt.Errorf("geçersiz gün: %d", d)
		}
	}
	return nil
}

// ActiveAt, t anının (loc saat diliminde) pencere içinde olup olmadığını döner.
func (s *Schedule) ActiveAt(t time.Time, loc *time.Location) bool {
	if s == nil {
		return true
	}
	t = t.In(loc)
	m := t.Hour()*60 + t.Minute()
	day := t.Weekday()

	switch {
	case s.Start == s.End:
		return s.hasDay(day)
	case s.Start < s.End:
		return m >= s.Start && m < s.End && s.hasDay(day)
	default: // gece yarısını aşan pencere
		if m >= s.Start {
			return s.hasDay(day)
		}
		if m < s.End {
			return s.hasDay((day + 6) % 7) // önceki gün başlayan pencere
		}
		return false
	}
}

func (s *Schedule) hasDay(d time.Weekday) bool {
	if len(s.Days) == 0 {
		return true
	}
	for _, x := range s.Days {
		if x == d {
			return true
		}
	}
	return false
}

// ScheduleText, zamanlamanın insan tarafından yazılan biçimidir (YAML ve REST API).
type ScheduleText struct {
	Days  []string `json:"days,omitempty" yaml:"days"`   // mon..sun veya pzt..paz
	Start string   `json:"start,omitempty" yaml:"start"` // "HH:MM", boş => 00:00
	End   string   `json:"end,omitempty" yaml:"end"`     // "HH:MM", boş => 24:00
}

var dayNames = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
	"paz": time.Sunday, "pzt": time.Monday, "sal": time.Tuesday, "çar": time.Wednesday,
	"per": time.Thursday, "cum": time.Friday, "cmt": time.Saturday,
}

var trDays = [...]string{"paz", "pzt", "sal", "çar", "per", "cum", "cmt"}

// Parse metin biçimini doğrulayıp Schedule'a çevirir.
func (t *ScheduleText) Parse() (*Schedule, error) {
	out := &Schedule{}
	for _, d := range t.Days {
		wd, ok := dayNames[strings.ToLower(strings.TrimSpace(d))]
		if !ok {
			return nil, fmt.Errorf("bilinmeyen gün %q (mon..sun veya pzt..paz)", d)
		}
		out.Days = append(out.Days, wd)
	}
	var err error
	if out.Start, err = parseHHMM(t.Start, 0); err != nil {
		return nil, err
	}
	if out.End, err = parseHHMM(t.End, 1440); err != nil {
		return nil, err
	}
	return out, out.Validate()
}

// Text zamanlamayı metin biçimine çevirir (Türkçe gün kısaltmalarıyla).
func (s *Schedule) Text() *ScheduleText {
	if s == nil {
		return nil
	}
	t := &ScheduleText{Start: fmt.Sprintf("%02d:%02d", s.Start/60, s.Start%60),
		End: fmt.Sprintf("%02d:%02d", s.End/60, s.End%60)}
	for _, d := range s.Days {
		t.Days = append(t.Days, trDays[d])
	}
	return t
}

func parseHHMM(s string, def int) (int, error) {
	if s == "" {
		return def, nil
	}
	var h, m int
	if n, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil || n != 2 || len(s) != 5 ||
		h < 0 || m < 0 || m > 59 || h > 24 || (h == 24 && m != 0) {
		return 0, fmt.Errorf("geçersiz saat %q (HH:MM bekleniyor)", s)
	}
	return h*60 + m, nil
}
