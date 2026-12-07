package apiserver

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
)

// REST: eski tek seçicili gövde ve yeni "selectors" gövdesi; başka kuralda
// geçen seçici uyarısı; simülasyon eşleşen seçiciyi döner.
func TestRuleSelectorsREST(t *testing.T) {
	e := startApp(t)
	var pol store.Policy
	e.do("POST", "/api/v1/policies", map[string]any{"name": "Destek"}).json(t, &pol)

	var old store.Rule
	if r := e.do("POST", "/api/v1/rules", map[string]any{"type": "group", "selector": "Destek", "policy_id": pol.ID}); r.code != 201 && r.code != 200 {
		t.Fatalf("eski gövde: %d %s", r.code, r.body)
	} else {
		r.json(t, &old)
	}
	if len(old.Selectors) != 1 || old.Selectors[0].Selector != "Destek" {
		t.Fatalf("eski gövde: %+v", old)
	}

	var multi store.Rule
	r := e.do("POST", "/api/v1/rules", map[string]any{"policy_id": pol.ID, "selectors": []map[string]string{
		{"type": "group", "selector": "Destek"}, {"type": "group", "selector": "Destek_Bilgi"}, {"type": "subnet", "selector": "10.0.5.0/24"}}})
	r.json(t, &multi)
	if len(multi.Selectors) != 3 || !slices.Equal(multi.Selectors[0].AlsoIn, []uint32{old.ID}) || multi.Selectors[1].AlsoIn != nil {
		t.Fatalf("çok seçicili: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/rules", map[string]any{"policy_id": pol.ID, "selectors": []map[string]string{
		{"type": "group", "selector": "Destek_Bilgi"}, {"type": "group", "selector": "destek_bilgi"}}}); r.code != http.StatusBadRequest {
		t.Errorf("tekrarlanan seçici: %d %s", r.code, r.body)
	}

	// Eski gövdeyle güncelleme kuralı tek seçiciye indirir.
	if r := e.do("PUT", "/api/v1/rules/"+fmt.Sprint(multi.ID), map[string]any{"type": "user", "selector": "zeynep", "policy_id": pol.ID},
		"If-Match", fmt.Sprintf(`"%d"`, multi.Version)); r.code != 200 {
		t.Fatalf("eski gövdeyle güncelleme: %d %s", r.code, r.body)
	}
	var got store.Rule
	e.do("GET", "/api/v1/rules/"+fmt.Sprint(multi.ID), nil).json(t, &got)
	if len(got.Selectors) != 1 || got.Selectors[0].Type != "user" || got.Type != "user" {
		t.Fatalf("güncel kural: %+v", got)
	}
	if r := e.do("PUT", "/api/v1/rules/"+fmt.Sprint(multi.ID), map[string]any{"policy_id": pol.ID, "selectors": []map[string]string{
		{"type": "subnet", "selector": "10.0.5.0/24"}, {"type": "group", "selector": "Destek_Bilgi"}}}); r.code != 200 {
		t.Fatalf("seçicilerle güncelleme: %d %s", r.code, r.body)
	}

	var o struct {
		RuleID   uint32 `json:"rule_id"`
		Selector string
	}
	e.do("POST", "/api/v1/simulate", map[string]any{"ip": "10.1.1.1", "domain": "example.com", "username": "ayse",
		"groups": []map[string]string{{"name": "destek_bilgi"}}}).json(t, &o)
	if o.RuleID != multi.ID || o.Selector != "group:Destek_Bilgi" {
		t.Errorf("simülasyon (grup): %+v", o)
	}
	e.do("POST", "/api/v1/simulate", map[string]any{"ip": "10.0.5.5", "domain": "example.com"}).json(t, &o)
	if o.RuleID != multi.ID || o.Selector != "subnet:10.0.5.0/24" {
		t.Errorf("simülasyon (subnet): %+v", o)
	}
}

// REST: "schedules" listesi, eski "schedule" nesnesi; simülasyon tutan aralığı döner.
func TestRuleSchedulesREST(t *testing.T) {
	e := startApp(t)
	var rule store.Rule
	r := e.do("POST", "/api/v1/rules", map[string]any{"type": "subnet", "selector": "10.5.0.0/16", "policy_id": 1,
		"schedules": []map[string]any{{"start": "12:00", "end": "14:00"}, {"start": "18:00", "end": "20:00"}}})
	r.json(t, &rule)
	if len(rule.Schedules) != 2 || rule.Schedule == nil || rule.Schedule.End != "14:00" {
		t.Fatalf("aralıklar: %d %s", r.code, r.body)
	}
	var old store.Rule
	e.do("POST", "/api/v1/rules", map[string]any{"type": "ip", "selector": "10.6.0.1", "policy_id": 1,
		"schedule": map[string]any{"start": "08:00", "end": "09:00"}}).json(t, &old)
	if len(old.Schedules) != 1 || old.Schedules[0].Start != "08:00" {
		t.Fatalf("eski gövde: %+v", old)
	}
	var o struct {
		RuleID        uint32               `json:"rule_id"`
		ScheduleRange *policy.ScheduleText `json:"schedule_range"`
	}
	at := time.Date(2026, 10, 21, 16, 30, 0, 0, time.UTC) // İstanbul 19:30
	e.do("POST", "/api/v1/simulate", map[string]any{"ip": "10.5.1.1", "domain": "example.com", "time": at}).json(t, &o)
	if o.RuleID != rule.ID || o.ScheduleRange == nil || o.ScheduleRange.Start != "18:00" {
		t.Errorf("simülasyon aralığı: %+v", o)
	}
	e.do("POST", "/api/v1/simulate", map[string]any{"ip": "10.5.1.1", "domain": "example.com", "time": at.Add(-3 * time.Hour)}).json(t, &o)
	if o.RuleID == rule.ID {
		t.Errorf("aralık dışında kural uygulanmamalı: %+v", o)
	}
}
