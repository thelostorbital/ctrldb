// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedTableIsValidAndSelfConsistent(t *testing.T) {
	table, err := EmbeddedTable()
	if err != nil {
		t.Fatalf("EmbeddedTable() unexpected error: %v", err)
	}
	if table.Currency() != "USD" || len(table.Revision()) != 64 {
		t.Fatalf("table currency %q revision %q", table.Currency(), table.Revision())
	}
	if table.Stale(testNow) {
		t.Fatalf("embedded table dated %s is already stale at %v", table.DateString(), testNow)
	}
	for _, source := range table.Sources() {
		if !strings.HasPrefix(source.URL, "https://cloud.google.com/") {
			t.Fatalf("source %q cites a non-official page %q", source.ID, source.URL)
		}
	}
	for _, machine := range table.Machines() {
		if _, ok := table.Disk(machine.Region, RunDiskType, DiskScopeZonal); !ok {
			t.Fatalf("machine %s in %s has no %s disk price, so it could never produce evidence", machine.Name, machine.Region, RunDiskType)
		}
	}
	if len(table.Disks()) == 0 {
		t.Fatal("embedded table prices no disks")
	}
}

func TestTableStalePredicate(t *testing.T) {
	table := fictionalTable(t)
	boundary := table.Date().Add(StaleAfter)
	if table.Stale(boundary) {
		t.Fatal("table is stale exactly at the 90-day boundary")
	}
	if !table.Stale(boundary.Add(time.Second)) {
		t.Fatal("table is not stale one second past the 90-day boundary")
	}
	if !(Table{}).Stale(testNow) {
		t.Fatal("zero table is not stale")
	}
	if table.Age(testNow) != testNow.Sub(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("Age() = %v", table.Age(testNow))
	}
}

func TestParseTableRejectsMalformedDocuments(t *testing.T) {
	replace := func(old, new string) string { return strings.Replace(fictionalTableJSON, old, new, 1) }
	tests := map[string]string{
		"empty":                    "",
		"trailing data":            fictionalTableJSON + "{}",
		"unknown field":            replace(`"currency"`, `"note": "x", "currency"`),
		"duplicate field":          replace(`"currency": "USD",`, `"currency": "USD", "currency": "USD",`),
		"case-folded root field":   replace(`"schema"`, `"Schema"`),
		"case-folded nested field": replace(`"hourNanos"`, `"HourNanos"`),
		"case-folded duplicate":    replace(`"currency": "USD",`, `"currency": "USD", "Currency": "USD",`),
		"wrong schema":             replace("price-table/v2", "price-table/v3"),
		"non-USD currency":         replace(`"currency": "USD"`, `"currency": "EUR"`),
		"malformed table date":     replace(`"tableDate": "2026-09-01"`, `"tableDate": "2026-9-1"`),
		"source after table date":  replace(`"retrievedAt": "2026-09-01"`, `"retrievedAt": "2026-09-02"`),
		"source before table date": replace(`"retrievedAt": "2026-09-01"`, `"retrievedAt": "2026-08-31"`),
		"source selection whitespace": replace(
			`"selection": "fictional fixture table"`,
			`"selection": " fictional fixture table"`,
		),
		"source selection control": replace(
			`"selection": "fictional fixture table"`,
			`"selection": "fictional\nfixture table"`,
		),
		"source selection too long": replace(`fictional fixture table`, strings.Repeat("x", 513)),
		"non-https source":          replace("https://cloud.google.com", "http://cloud.google.com"),
		"non-official source":       replace("https://cloud.google.com", "https://pricing.example.invalid"),
		"no sources":                replace(`"sources": [`, `"sources": [], "unused": [`),
		"machine cites unknown src": replace(`"hourNanos": 33503000, "sourceId": "fixture"`, `"hourNanos": 33503000, "sourceId": "other"`),
		"zero machine price":        replace(`"hourNanos": 33503000`, `"hourNanos": 0`),
		"zero disk price":           replace(`"gibHourNanos": 136986`, `"gibHourNanos": 0`),
		"regional disk scope":       replace(`"scope": "zonal", "gibHourNanos": 136986`, `"scope": "regional", "gibHourNanos": 136986`),
		"invalid region":            replace(`"region": "us-central1", "name": "e2-medium"`, `"region": "US_CENTRAL", "name": "e2-medium"`),
		"duplicate machine":         replace(`"name": "e2-standard-4", "guestCpus": 4, "memoryMiB": 16384`, `"name": "e2-medium", "guestCpus": 4, "memoryMiB": 16384`),
		"duplicate disk":            replace(`"type": "pd-standard"`, `"type": "pd-balanced"`),
		"negative cpu":              replace(`"guestCpus": 2`, `"guestCpus": -2`),
		"unknown component":         replace(`"kind": "cloud-nat"`, `"kind": "future-service"`),
		"duplicate component":       replace(`"kind": "scheduler"`, `"kind": "cloud-nat"`),
		"missing component": strings.Replace(
			fictionalTableJSON,
			`{"region": "us-central1", "kind": "scheduler", "amountMicros": 0, "basis": "fictional bounded Scheduler usage", "sourceId": "fixture"},`,
			"",
			1,
		),
		"negative component":         replace(`"amountMicros": 0`, `"amountMicros": -1`),
		"component unknown source":   replace(`"kind": "cloud-nat", "amountMicros": 0, "basis": "fictional bounded NAT usage", "sourceId": "fixture"`, `"kind": "cloud-nat", "amountMicros": 0, "basis": "fictional bounded NAT usage", "sourceId": "other"`),
		"component control in basis": replace(`"basis": "fictional bounded NAT usage"`, `"basis": "fictional\nbounded NAT usage"`),
		"component basis too long":   replace(`fictional bounded NAT usage`, strings.Repeat("x", 513)),
		"component-only region":      replace(`"region": "us-central1", "kind": "cloud-nat"`, `"region": "europe-west1", "kind": "cloud-nat"`),
		"v1 cannot carry components": replace("price-table/v2", "price-table/v1"),
		"null document":              "null",
		"array document":             "[]",
	}
	for name, document := range tests {
		t.Run(name, func(t *testing.T) {
			if document == fictionalTableJSON {
				t.Fatal("test case did not modify the fixture")
			}
			_, err := ParseTable([]byte(document))
			if !errors.Is(err, ErrInvalidPriceTable) {
				t.Fatalf("error = %v, want ErrInvalidPriceTable", err)
			}
		})
	}
}

func TestParseTableValidatesCanonicalGCPRegions(t *testing.T) {
	tests := []struct {
		name   string
		region string
		valid  bool
	}{
		{name: "single digit ordinal", region: "us-central1", valid: true},
		{name: "multiple digit ordinal", region: "europe-west12", valid: true},
		{name: "multiple geographic segments", region: "northamerica-northeast2", valid: true},
		{name: "missing ordinal", region: "europe-west", valid: false},
		{name: "non-numeric ordinal", region: "europe-west12a", valid: false},
		{name: "numeric geographic segment", region: "europe-1west2", valid: false},
		{name: "empty geographic segment", region: "europe--west12", valid: false},
		{name: "underscore", region: "europe_west12", valid: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := strings.ReplaceAll(fictionalTableJSON, testRegion, test.region)
			table, err := ParseTable([]byte(document))
			if test.valid {
				if err != nil {
					t.Fatalf("ParseTable() unexpected error: %v", err)
				}
				if _, ok := table.Machine(test.region, testMachine); !ok {
					t.Fatalf("Machine(%q, %q) did not return the parsed price", test.region, testMachine)
				}
				if _, ok := table.Disk(test.region, RunDiskType, DiskScopeZonal); !ok {
					t.Fatalf("Disk(%q, %q, %q) did not return the parsed price", test.region, RunDiskType, DiskScopeZonal)
				}
				return
			}
			if !errors.Is(err, ErrInvalidPriceTable) {
				t.Fatalf("ParseTable() error = %v, want ErrInvalidPriceTable", err)
			}
		})
	}
}

func TestParseTableExposesDetachedCopies(t *testing.T) {
	table := fictionalTable(t)
	table.Machines()[0].HourNanos = 1
	table.Disks()[0].GiBHourNanos = 1
	table.Components()[0].Basis = "tampered"
	table.Sources()[0].URL = "https://tampered.example.invalid/"
	regions := table.Regions()
	regions[0] = "europe-west1"
	price, ok := table.Machine(testRegion, testMachine)
	if !ok || price.HourNanos != 33_503_000 || table.Sources()[0].URL != "https://cloud.google.com/fixture-pricing" ||
		len(table.Regions()) != 1 || table.Regions()[0] != testRegion || table.Components()[0].Basis != "fictional bounded NAT usage" {
		t.Fatal("accessor results are not detached from the table")
	}
	if _, ok := table.Machine("europe-west1", testMachine); ok {
		t.Fatal("unknown region resolved to a price")
	}
	if _, ok := table.Disk(testRegion, "pd-balanced", "regional"); ok {
		t.Fatal("unpriced scope resolved to a price")
	}
}
