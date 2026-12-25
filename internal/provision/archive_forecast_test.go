// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"strings"
	"testing"
	"time"
)

func archiveForecastFixture(t *testing.T) (Plan, time.Time, []byte) {
	p, at, _ := storageForecastFixture(t)
	r, err := p.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(archiveForecastWire{"AuditArchiveForecastV1", r.DocumentSHA256, pricing.RegionalArchiveUsage{Seconds: 3600, LiveBytes: 100, EarlyDeletedBytes: 100, EarlyDeleteRemainingSeconds: 86400}})
	if err != nil {
		t.Fatal(err)
	}
	return p, at, raw
}
func TestAuditArchiveForecastBindingAndExplicitZeros(t *testing.T) {
	p, at, raw := archiveForecastFixture(t)
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", " ") != nil {
		t.Fatal("fixture")
	}
	f, err := ParseAuditArchiveForecast(pretty.Bytes(), p, at)
	if err != nil {
		t.Fatal(err)
	}
	if !f.ForPlan(p, 3600, at) || f.ForPlan(p, 3601, at) || f.ForPlan(p, 3600, at.Add(time.Hour)) || f.ForPlan(Plan{}, 3600, at) {
		t.Fatal("binding")
	}
	u := f.Usage()
	if u.ClassAOperations != 0 || u.LiveBytes != 100 || u.EarlyDeleteRemainingSeconds != 86400 {
		t.Fatal("assumptions changed")
	}
	u.LiveBytes = 0
	if f.Usage().LiveBytes != 100 {
		t.Fatal("alias")
	}
	b := f.JSON()
	b[0] = 0
	if !json.Valid(f.JSON()) {
		t.Fatal("alias")
	}
	again, err := ParseAuditArchiveForecast(f.JSON(), p, at)
	if err != nil || !bytes.Equal(again.JSON(), f.JSON()) {
		t.Fatal("canonical roundtrip")
	}
}
func TestAuditArchiveForecastRejectsPartialAmbiguousAndForeignInput(t *testing.T) {
	p, at, raw := archiveForecastFixture(t)
	for _, field := range []string{"seconds", "liveBytes", "noncurrentBytes", "softDeletedBytes", "classAOperations", "classBOperations", "retrievalBytes", "earlyDeletedBytes", "earlyDeleteRemainingSeconds"} {
		for _, fault := range []string{"missing", "null", "negative", "fraction", "overflow", "case", "duplicate"} {
			t.Run(field+"/"+fault, func(t *testing.T) {
				var w map[string]json.RawMessage
				if json.Unmarshal(raw, &w) != nil {
					t.Fatal("fixture")
				}
				original := w[field]
				switch fault {
				case "missing":
					delete(w, field)
				case "null":
					w[field] = []byte("null")
				case "negative":
					w[field] = []byte("-1")
				case "fraction":
					w[field] = []byte("1.5")
				case "overflow":
					w[field] = []byte("9223372036854775808")
				case "case":
					delete(w, field)
					w[strings.ToUpper(field)] = original
				}
				b, err := json.Marshal(w)
				if err != nil {
					t.Fatal(err)
				}
				if fault == "duplicate" {
					b = append([]byte(`{"`+field+`":0,`), b[1:]...)
				}
				if f, err := ParseAuditArchiveForecast(b, p, at); err == nil || f.JSON() != nil {
					t.Fatal("ambiguous accepted")
				}
			})
		}
	}
	for _, mutate := range []func(map[string]any){func(w map[string]any) { w["planSha256"] = strings.Repeat("f", 64) }, func(w map[string]any) { w["schema"] = "StorageForecastV1" }, func(w map[string]any) { w["seconds"] = 0 }, func(w map[string]any) { w["earlyDeleteRemainingSeconds"] = pricing.ArchiveMinimumDurationSeconds + 1 }, func(w map[string]any) { w["discount"] = true }} {
		var w map[string]any
		if err := json.Unmarshal(raw, &w); err != nil {
			t.Fatal(err)
		}
		mutate(w)
		b, err := json.Marshal(w)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseAuditArchiveForecast(b, p, at); err == nil {
			t.Fatal("bad forecast")
		}
	}
	for _, bad := range [][]byte{nil, []byte(`null`), append(raw, []byte(`{}`)...), append([]byte(strings.Repeat(" ", MaxArchiveForecastBytes)), raw...), []byte(`[]`)} {
		if _, err := ParseAuditArchiveForecast(bad, p, at); err == nil {
			t.Fatal("invalid input")
		}
	}
	if _, err := ParseAuditArchiveForecast(raw, p, at.Add(time.Hour)); err == nil {
		t.Fatal("expired plan")
	}
}
