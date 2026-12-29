// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func backupGrowthFixture(t *testing.T) (Plan, time.Time, []byte, StorageForecast) {
	t.Helper()
	p, at, raw := storageForecastFixture(t)
	r, err := p.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	growth, err := json.Marshal(backupGrowthWire{"BackupGrowthForecastV1", r.DocumentSHA256, 3600, 10, 20, 2, 15, 7, 3})
	if err != nil {
		t.Fatal(err)
	}
	var w storageForecastWire
	if json.Unmarshal(raw, &w) != nil {
		t.Fatal("fixture")
	}
	for i := range w.Buckets {
		n := int64(4)
		w.Buckets[i].ClassAOperations = &n
	}
	raw, err = json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseStorageForecast(raw, p, at)
	if err != nil {
		t.Fatal(err)
	}
	return p, at, growth, f
}
func TestBackupGrowthRetainsBytesAndBindsDRForecast(t *testing.T) {
	p, at, raw, storage := backupGrowthFixture(t)
	f, err := ParseBackupGrowthForecast(raw, p, at)
	if err != nil {
		t.Fatal(err)
	}
	if f.NewBytes() != 40 || f.MinimumHomeBytes() != 50 || f.MinimumDRBytes() != 60 || f.MinimumWritesPerBucket() != 4 {
		t.Fatal("growth arithmetic")
	}
	if !f.CoveredBy(p, storage, 3600, 40, at) || f.CoveredBy(p, storage, 3600, 39, at) || f.CoveredBy(p, storage, 3601, 40, at) || f.CoveredBy(Plan{}, storage, 3600, 40, at) || f.CoveredBy(p, storage, 3600, 40, at.Add(time.Hour)) {
		t.Fatal("scope/transfer coverage")
	}
	b := f.JSON()
	b[0] = 0
	if !json.Valid(f.JSON()) {
		t.Fatal("mutable forecast")
	}
	again, err := ParseBackupGrowthForecast(f.JSON(), p, at)
	if err != nil || !bytes.Equal(again.JSON(), f.JSON()) {
		t.Fatal("canonical roundtrip", err)
	}
	// Versions and soft-deleted bytes still occupy capacity; they are not free.
	var w storageForecastWire
	if json.Unmarshal(storage.JSON(), &w) != nil {
		t.Fatal("fixture")
	}
	for i := range w.Buckets {
		a, b, c := int64(10), int64(20), int64(30)
		w.Buckets[i].LiveBytes = &a
		w.Buckets[i].NoncurrentBytes = &b
		w.Buckets[i].SoftDeletedBytes = &c
	}
	altered, _ := json.Marshal(w)
	allStates, err := ParseStorageForecast(altered, p, at)
	if err != nil || !f.CoveredBy(p, allStates, 3600, 40, at) {
		t.Fatal("retained states discarded", err)
	}
	for _, id := range []string{"backup", "dr-backup"} {
		for _, fault := range []string{"capacity", "writes"} {
			var w storageForecastWire
			if json.Unmarshal(storage.JSON(), &w) != nil {
				t.Fatal("fixture")
			}
			for i := range w.Buckets {
				if w.Buckets[i].ResourceID == id {
					n := int64(3)
					if fault == "capacity" {
						w.Buckets[i].LiveBytes = &n
					} else {
						w.Buckets[i].ClassAOperations = &n
					}
				}
			}
			b, _ := json.Marshal(w)
			under, err := ParseStorageForecast(b, p, at)
			if err != nil {
				t.Fatal(err)
			}
			if f.CoveredBy(p, under, 3600, 40, at) {
				t.Fatal("underforecast admitted", id, fault)
			}
		}
	}
}
func TestBackupGrowthRejectsAmbiguousNegativeAndOverflow(t *testing.T) {
	p, at, raw, _ := backupGrowthFixture(t)
	for _, field := range []string{"schema", "planSha256", "seconds", "startingHomeBytes", "startingDRBytes", "baseBackupCount", "bytesPerBaseBackup", "pitrBytes", "otherNewBytes"} {
		for _, fault := range []string{"missing", "null", "duplicate", "case"} {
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
			case "case":
				delete(w, field)
				w[strings.ToUpper(field)] = original
			}
			b, _ := json.Marshal(w)
			if fault == "duplicate" {
				b = append([]byte(`{"`+field+`":`+string(original)+`,`), b[1:]...)
			}
			if f, err := ParseBackupGrowthForecast(b, p, at); err == nil || f.JSON() != nil {
				t.Fatal("ambiguous accepted", field, fault)
			}
		}
	}
	for _, change := range []func(*backupGrowthWire){
		func(w *backupGrowthWire) { w.Seconds = 0 }, func(w *backupGrowthWire) { w.BaseBackupCount = -1 }, func(w *backupGrowthWire) { w.PITRBytes = -1 }, func(w *backupGrowthWire) { w.StartingHomeBytes = -1 }, func(w *backupGrowthWire) { w.StartingDRBytes = -1 }, func(w *backupGrowthWire) { w.OtherNewBytes = -1 }, func(w *backupGrowthWire) { w.BytesPerBaseBackup = -1 }, func(w *backupGrowthWire) { w.BytesPerBaseBackup = 0 },
		func(w *backupGrowthWire) { w.BaseBackupCount = math.MaxInt64 }, func(w *backupGrowthWire) { w.PITRBytes = math.MaxInt64 }, func(w *backupGrowthWire) { w.StartingHomeBytes = math.MaxInt64 }, func(w *backupGrowthWire) { w.StartingDRBytes = math.MaxInt64 }, func(w *backupGrowthWire) { w.PlanSHA256 = strings.Repeat("f", 64) }, func(w *backupGrowthWire) { w.Schema = "OtherV1" },
	} {
		var w backupGrowthWire
		if json.Unmarshal(raw, &w) != nil {
			t.Fatal("fixture")
		}
		change(&w)
		b, _ := json.Marshal(w)
		if _, err := ParseBackupGrowthForecast(b, p, at); err == nil {
			t.Fatal("bad growth accepted")
		}
	}
	for _, b := range [][]byte{nil, []byte(`null`), append(raw, raw...), bytes.Replace(raw, []byte(`"pitrBytes":7`), []byte(`"pitrBytes":1.5`), 1), bytes.Replace(raw, []byte(`"pitrBytes":7`), []byte(`"pitrBytes":9223372036854775808`), 1), append(bytes.Repeat([]byte(" "), MaxBackupGrowthForecastBytes), raw...)} {
		if _, err := ParseBackupGrowthForecast(b, p, at); err == nil {
			t.Fatal("invalid input")
		}
	}
}
