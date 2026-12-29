// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func storageForecastFixture(t *testing.T) (Plan, time.Time, []byte) {
	t.Helper()
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	v, err := p.Review(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	buckets := []map[string]any{}
	for _, id := range []string{"dr-backup", "backup", "control", "audit"} {
		buckets = append(buckets, map[string]any{"resourceId": id, "liveBytes": 100, "noncurrentBytes": 0, "softDeletedBytes": 0, "classAOperations": 0, "classBOperations": 1})
	}
	raw, err := json.Marshal(map[string]any{"schema": "StorageForecastV1", "planSha256": v.DocumentSHA256, "seconds": 3600, "buckets": buckets})
	if err != nil {
		t.Fatal(err)
	}
	return p, r.Now, raw
}
func TestStorageForecastExplicitZerosOrderingAndBinding(t *testing.T) {
	p, at, raw := storageForecastFixture(t)
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	f, err := ParseStorageForecast(pretty.Bytes(), p, at)
	if err != nil {
		t.Fatal(err)
	}
	if !f.ForPlan(p, 3600, at) || f.ForPlan(p, 3601, at) || f.ForPlan(p, 3600, at.Add(time.Hour)) || f.ForPlan(Plan{}, 3600, at) {
		t.Fatal("forecast binding lost")
	}
	buckets := f.Buckets()
	if len(buckets) != 4 || buckets[0].ResourceID != "audit" || buckets[3].ResourceID != "dr-backup" || buckets[0].Usage.Seconds != 3600 || buckets[0].Usage.ClassAOperations != 0 {
		t.Fatal("normalization changed assumptions")
	}
	buckets[0].Usage.LiveBytes = 0
	if f.Buckets()[0].Usage.LiveBytes != 100 {
		t.Fatal("aliased usage")
	}
	copy := f.JSON()
	copy[0] = 0
	if !json.Valid(f.JSON()) {
		t.Fatal("aliased JSON")
	}
	again, err := ParseStorageForecast(f.JSON(), p, at)
	if err != nil || !bytes.Equal(again.JSON(), f.JSON()) {
		t.Fatal("canonical roundtrip", err)
	}
}
func TestStorageForecastRejectsAmbiguousPartialOrForeignInput(t *testing.T) {
	p, at, raw := storageForecastFixture(t)
	for name, mutate := range map[string]func(map[string]any){
		"wrong plan":            func(w map[string]any) { w["planSha256"] = strings.Repeat("a", 64) },
		"wrong schema":          func(w map[string]any) { w["schema"] = "StorageForecastV2" },
		"missing seconds":       func(w map[string]any) { delete(w, "seconds") },
		"zero seconds":          func(w map[string]any) { w["seconds"] = 0 },
		"fractional count":      func(w map[string]any) { w["buckets"].([]any)[0].(map[string]any)["liveBytes"] = 1.5 },
		"missing explicit zero": func(w map[string]any) { delete(w["buckets"].([]any)[0].(map[string]any), "noncurrentBytes") },
		"null count":            func(w map[string]any) { w["buckets"].([]any)[0].(map[string]any)["softDeletedBytes"] = nil },
		"negative":              func(w map[string]any) { w["buckets"].([]any)[0].(map[string]any)["classAOperations"] = -1 },
		"unknown field":         func(w map[string]any) { w["freeTier"] = true },
		"missing bucket":        func(w map[string]any) { w["buckets"] = w["buckets"].([]any)[:3] },
		"duplicate bucket":      func(w map[string]any) { b := w["buckets"].([]any); b[1] = b[0] },
		"foreign bucket":        func(w map[string]any) { w["buckets"].([]any)[0].(map[string]any)["resourceId"] = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			var w map[string]any
			if err := json.Unmarshal(raw, &w); err != nil {
				t.Fatal(err)
			}
			mutate(w)
			b, err := json.Marshal(w)
			if err != nil {
				t.Fatal(err)
			}
			f, err := ParseStorageForecast(b, p, at)
			if err == nil || f.JSON() != nil {
				t.Fatal("invalid input accepted")
			}
		})
	}
	for _, b := range []string{
		strings.Replace(string(raw), `"seconds":3600`, `"seconds":3600,"seconds":1`, 1),
		strings.Replace(string(raw), `"liveBytes":100`, `"liveBytes":100,"liveBytes":0`, 1),
		strings.Replace(string(raw), `"seconds":3600`, `"Seconds":3600`, 1),
		strings.Replace(string(raw), `"seconds":3600`, `"seconds":9223372036854775808`, 1),
		string(raw) + `{}`, strings.Repeat(" ", MaxStorageForecastBytes) + string(raw),
	} {
		if f, err := ParseStorageForecast([]byte(b), p, at); err == nil || f.JSON() != nil {
			t.Fatal("ambiguous/oversize accepted")
		}
	}
	if _, err := ParseStorageForecast(raw, p, at.Add(time.Hour)); err == nil {
		t.Fatal("expired plan accepted")
	}
}

func TestStorageForecastRequiresPreviouslyReviewedProfiles(t *testing.T) {
	p, at, raw := storageForecastFixture(t)
	var planWireValue planWire
	if err := json.Unmarshal(p.JSON(), &planWireValue); err != nil {
		t.Fatal(err)
	}
	planWireValue.StorageProfiles = nil
	old, err := Parse(rehashNetworkPlan(t, planWireValue))
	if err != nil {
		t.Fatal(err)
	}
	r, err := old.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	var w map[string]any
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	w["planSha256"] = r.DocumentSHA256
	encoded, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseStorageForecast(encoded, old, at); err == nil {
		t.Fatal("unreviewed bucket profiles inferred")
	}
}
