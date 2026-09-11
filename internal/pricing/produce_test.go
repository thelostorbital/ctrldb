// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// Golden evidence for the fictional table: (33,503,000 + 100 × 136,986)
// nano-USD/h × 3 instances × 8 h = 1,132,838,400 nano-USD → 1,132,839 µUSD.
const goldenEstimateMicros = int64(1_132_839)

func TestProduceGoldenEvidence(t *testing.T) {
	table := fictionalTable(t)
	evidence := mustProduce(t, table, defaultCaps(), defaultPreflight(t))

	expected := bootstrap.PricingEvidence{
		MachineType: testMachine, Region: testRegion, Zone: testZone, GuestCPUs: 2, MemoryMiB: 4096,
		DiskGiB: 100, Instances: 3, LifetimeSeconds: 8 * 3600, EstimatedRunMicros: goldenEstimateMicros,
		Currency: "USD", PriceTableDate: "2026-09-01", PriceTableRevision: table.Revision(),
		PriceTableRegions: []string{testRegion}, Sources: []bootstrap.PricingSource{{ID: "fixture", URL: "https://cloud.google.com/fixture-pricing", RetrievedAt: "2026-09-01", Selection: "fictional fixture table"}},
		Schema:     bootstrap.PricingSchemaV2,
		ObservedAt: testNow, ValidUntil: testNow.Add(4 * time.Minute), Revision: evidence.Revision,
	}
	if !reflect.DeepEqual(evidence, expected) {
		t.Fatalf("evidence = %+v, want %+v", evidence, expected)
	}
	if len(evidence.Revision) != 64 || strings.Trim(evidence.Revision, "0123456789abcdef") != "" {
		t.Fatalf("revision %q is not lowercase SHA-256 hex", evidence.Revision)
	}
}

func TestProduceRevisionIsByteStableAndCompilerCompatible(t *testing.T) {
	first := mustProduce(t, fictionalTable(t), defaultCaps(), defaultPreflight(t))
	second := mustProduce(t, fictionalTable(t), defaultCaps(), defaultPreflight(t))
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("evidence is not deterministic: %+v vs %+v", first, second)
	}

	cleared := first
	cleared.Revision = ""
	encoded, err := json.Marshal(cleared)
	if err != nil {
		t.Fatalf("json.Marshal() unexpected error: %v", err)
	}
	digest := sha256.Sum256(encoded)
	if want := hex.EncodeToString(digest[:]); first.Revision != want {
		t.Fatalf("revision %q does not equal the compiler's cleared-field SHA-256 %q", first.Revision, want)
	}

	tampered := first
	tampered.EstimatedRunMicros++
	revision, err := Revision(tampered)
	if err != nil {
		t.Fatalf("Revision() unexpected error: %v", err)
	}
	if revision == first.Revision {
		t.Fatal("changing a cost field retained the revision")
	}
}

func TestProduceValidUntilNeverOutlivesTheObservation(t *testing.T) {
	seed := preflightSeed([]observation.MachineType{observedMachine(testMachine, 2, 4096)})
	seed.ValidUntil = testNow.Add(2 * time.Minute)
	evidence := mustProduce(t, fictionalTable(t), defaultCaps(), preflightFromSeed(t, seed))
	if !evidence.ValidUntil.Equal(testNow.Add(2 * time.Minute)) {
		t.Fatalf("ValidUntil = %v, want the observation's %v", evidence.ValidUntil, testNow.Add(2*time.Minute))
	}

	seed.ValidUntil = testNow.Add(4 * time.Minute)
	seed.ObservedAt = testNow.Add(-30 * time.Second)
	evidence = mustProduce(t, fictionalTable(t), defaultCaps(), preflightFromSeed(t, seed))
	if !evidence.ValidUntil.Equal(testNow.Add(4 * time.Minute)) {
		t.Fatalf("ValidUntil = %v, want %v", evidence.ValidUntil, testNow.Add(4*time.Minute))
	}
}

func TestProduceRoundsUpToWholeMicroUSD(t *testing.T) {
	caps := capOverrides{machineType: testMachine, diskGiB: 1, instances: 1, lifetime: "1h", usdCap: 25}
	evidence := mustProduce(t, fictionalTable(t), caps, defaultPreflight(t))
	// 33,503,000 + 136,986 = 33,639,986 nano-USD → 33,639.986 µUSD → 33,640.
	if evidence.EstimatedRunMicros != 33_640 {
		t.Fatalf("EstimatedRunMicros = %d, want 33640 (rounded up)", evidence.EstimatedRunMicros)
	}

	caps.lifetime = "10s"
	evidence = mustProduce(t, fictionalTable(t), caps, defaultPreflight(t))
	// 33,639,986 × 10 / 3600 = 93,444.405… nano-USD → 93.444… µUSD → 94.
	if evidence.EstimatedRunMicros != 94 {
		t.Fatalf("EstimatedRunMicros = %d, want 94 (rounded up)", evidence.EstimatedRunMicros)
	}
}

func TestProduceCapBoundary(t *testing.T) {
	caps := defaultCaps()
	caps.usdCap = json.Number("1.132839")
	evidence := mustProduce(t, fictionalTable(t), caps, defaultPreflight(t))
	if evidence.EstimatedRunMicros != goldenEstimateMicros {
		t.Fatalf("EstimatedRunMicros = %d, want %d", evidence.EstimatedRunMicros, goldenEstimateMicros)
	}

	caps.usdCap = json.Number("1.132838")
	_, err := ProduceWithTable(fictionalTable(t), harnessConfiguration(t, caps), defaultPreflight(t), testNow)
	if !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("error = %v, want ErrCapExceeded", err)
	}
}

func TestProduceRefusesUnrepresentableEstimate(t *testing.T) {
	caps := capOverrides{machineType: testMachine, diskGiB: 1_000_000_000_000, instances: 100, lifetime: "8760h", usdCap: 25}
	_, err := ProduceWithTable(fictionalTable(t), harnessConfiguration(t, caps), defaultPreflight(t), testNow)
	if !errors.Is(err, ErrUnrepresentableCost) {
		t.Fatalf("error = %v, want ErrUnrepresentableCost", err)
	}
}

func TestProduceFailsClosedOnUnpricedSelection(t *testing.T) {
	tests := []struct {
		name      string
		table     string
		caps      capOverrides
		preflight func(*testing.T) observation.HarnessPreflight
	}{
		{
			name: "machine type absent from table", table: fictionalTableJSON,
			caps: capOverrides{machineType: "e2-standard-8", diskGiB: 100, instances: 1, lifetime: "1h", usdCap: 25},
			preflight: func(t *testing.T) observation.HarnessPreflight {
				return preflightWith(t, observedMachine("e2-standard-8", 8, 32768))
			},
		},
		{
			name: "region absent from table", caps: defaultCaps(), preflight: defaultPreflight,
			table: strings.ReplaceAll(fictionalTableJSON, `"region": "us-central1"`, `"region": "europe-west1"`),
		},
		{
			name: "run disk type absent from region", caps: defaultCaps(), preflight: defaultPreflight,
			table: strings.ReplaceAll(fictionalTableJSON, `"type": "pd-balanced"`, `"type": "pd-ssd"`),
		},
		{
			name: "observed shape differs from priced shape", table: fictionalTableJSON, caps: defaultCaps(),
			preflight: func(t *testing.T) observation.HarnessPreflight {
				return preflightWith(t, observedMachine(testMachine, 4, 4096))
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			table, err := ParseTable([]byte(test.table))
			if err != nil {
				t.Fatalf("ParseTable() unexpected error: %v", err)
			}
			_, err = ProduceWithTable(table, harnessConfiguration(t, test.caps), test.preflight(t), testNow)
			if !errors.Is(err, ErrUnpricedSelection) {
				t.Fatalf("error = %v, want ErrUnpricedSelection", err)
			}
		})
	}
}

func TestProduceFailsClosedOnInvalidRequest(t *testing.T) {
	tests := []struct {
		name      string
		now       time.Time
		preflight func(*testing.T) observation.HarnessPreflight
	}{
		{name: "zero time", now: time.Time{}, preflight: defaultPreflight},
		{name: "stale observation", now: testNow.Add(10 * time.Minute), preflight: defaultPreflight},
		{name: "future observation", now: testNow.Add(-5 * time.Minute), preflight: defaultPreflight},
		{name: "machine absent from observation", now: testNow, preflight: func(t *testing.T) observation.HarnessPreflight {
			return preflightWith(t, observedMachine("e2-standard-4", 4, 16384))
		}},
		{name: "observation for another project", now: testNow, preflight: func(t *testing.T) observation.HarnessPreflight {
			seed := preflightSeed([]observation.MachineType{observedMachine(testMachine, 2, 4096)})
			seed.Project = "other-project"
			seed.Regions[0].ProviderID = strings.ReplaceAll(seed.Regions[0].ProviderID, testProject, "other-project")
			seed.Zones[0].ProviderID = strings.ReplaceAll(seed.Zones[0].ProviderID, testProject, "other-project")
			seed.MachineTypes[0].ProviderID = strings.ReplaceAll(seed.MachineTypes[0].ProviderID, testProject, "other-project")
			return preflightFromSeed(t, seed)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := ProduceWithTable(fictionalTable(t), harnessConfiguration(t, defaultCaps()), test.preflight(t), test.now)
			if !errors.Is(err, ErrInvalidPricingRequest) {
				t.Fatalf("error = %v, want ErrInvalidPricingRequest", err)
			}
		})
	}
}

func TestProduceRejectsUnparsedTable(t *testing.T) {
	_, err := ProduceWithTable(Table{}, harnessConfiguration(t, defaultCaps()), defaultPreflight(t), testNow)
	if !errors.Is(err, ErrInvalidPriceTable) {
		t.Fatalf("error = %v, want ErrInvalidPriceTable", err)
	}
}

func TestProduceNormalizesNowToUTC(t *testing.T) {
	local := time.FixedZone("fixture", 5*3600+1800)
	evidence, err := ProduceWithTable(fictionalTable(t), harnessConfiguration(t, defaultCaps()), defaultPreflight(t), testNow.In(local))
	if err != nil {
		t.Fatalf("ProduceWithTable() unexpected error: %v", err)
	}
	if _, offset := evidence.ObservedAt.Zone(); offset != 0 || !evidence.ObservedAt.Equal(testNow) {
		t.Fatalf("ObservedAt = %v, want UTC %v", evidence.ObservedAt, testNow)
	}
	if _, offset := evidence.ValidUntil.Zone(); offset != 0 {
		t.Fatalf("ValidUntil = %v is not UTC", evidence.ValidUntil)
	}
}
