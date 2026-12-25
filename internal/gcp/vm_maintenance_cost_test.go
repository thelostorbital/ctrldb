// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestOriginalVMMaintenanceCostKeepsAllModeledChargesExceptOriginalCompute(t *testing.T) {
	b, _, now := originalMaintenanceFixture(t)
	s := b.source
	u, month := growthMonthlyWorkloadForSource(t, s, now)
	shape, catalogs := growthMonthlyCatalogFixture(t, s, u, month, now)
	shape.ValidUntil = now.Add(time.Hour)
	for key, catalog := range catalogs {
		catalog.validUntil = now.Add(time.Hour)
		catalogs[key] = catalog
	}
	monthly, err := priceDiskGrowthMonthly(s, shape, u, catalogs, s.data.SizeGiB, s.data.SizeGiB+1, month, now)
	if err != nil {
		t.Fatal("modeled monthly workload", err)
	}
	monthly = bindGrowthCostFixture(t, s, monthly, now, time.Hour)
	got, err := prepareOriginalVMMaintenanceCost(b, monthly, now)
	if err != nil || !got.current(b, now) || got.current(b, got.cost.ValidUntil) || got.cost.RunningMonthlyMicros != monthly.baselineMicros ||
		got.cost.RetainedMonthlyMicros >= got.cost.RunningMonthlyMicros || got.cost.ValidUntil.After(now.Add(provision.VMMaintenanceReviewValidity)) {
		t.Fatal("modeled maintenance cost missing or outlived quote", err)
	}
	var retained struct {
		RunningForecastSHA256                                              string
		RunningMonthlyMicros, ExcludedComputeMicros, RetainedMonthlyMicros int64
		CompleteWorkloadCoverage                                           bool
		ExcludedCompute                                                    []json.RawMessage
	}
	var running struct {
		MonthlyMicros            int64
		CompleteWorkloadCoverage bool
		ModeledMonthly           json.RawMessage
	}
	if json.Unmarshal(got.RunningJSON(), &running) != nil || json.Unmarshal(got.RetainedJSON(), &retained) != nil ||
		running.MonthlyMicros != monthly.baselineMicros || !bytes.Equal(running.ModeledMonthly, monthly.JSON()) || running.CompleteWorkloadCoverage ||
		retained.CompleteWorkloadCoverage || retained.RunningForecastSHA256 != got.cost.RunningForecastSHA256 ||
		retained.RunningMonthlyMicros != monthly.baselineMicros || len(retained.ExcludedCompute) != 2 ||
		retained.ExcludedComputeMicros <= 0 || retained.RetainedMonthlyMicros != monthly.baselineMicros-retained.ExcludedComputeMicros {
		t.Fatal("running and retained scenarios lost cost components")
	}
	copyJSON := got.RetainedJSON()
	copyJSON[0] = '!'
	if got.RetainedJSON()[0] != '{' {
		t.Fatal("forecast alias")
	}
	for _, fault := range []string{"no inventory", "no secrets", "no NAT", "retained binding", "secret binding", "NAT binding", "retained expiry", "secret expiry", "NAT expiry", "workload drift", "foreign source", "old capacity", "synthetic increment", "receipt hash", "subtotal", "wrong compute", "reallocated compute", "stale", "expired"} {
		t.Run(fault, func(t *testing.T) {
			candidate := monthly
			at := now
			switch fault {
			case "no inventory":
				candidate.retained = nil
			case "no secrets":
				candidate.secrets = nil
			case "no NAT":
				candidate.nat = nil
			case "retained expiry":
				inventory := *candidate.retained
				inventory.validUntil = now
				candidate.retained = &inventory
			case "secret expiry":
				inventory := *candidate.secrets
				inventory.validUntil = now
				candidate.secrets = &inventory
			case "NAT expiry":
				inventory := *candidate.nat
				inventory.validUntil = now
				candidate.nat = &inventory
			case "retained binding", "secret binding", "NAT binding", "workload drift":
				var wire diskGrowthMonthlyWire
				if err := json.Unmarshal(candidate.document, &wire); err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "retained binding":
					wire.RetainedStorage = json.RawMessage(`{}`)
				case "secret binding":
					wire.SecretInventory = json.RawMessage(`{}`)
				case "NAT binding":
					wire.NATInventory = json.RawMessage(`{}`)
				case "workload drift":
					var workload map[string]json.RawMessage
					if err := json.Unmarshal(wire.Workload, &workload); err != nil {
						t.Fatal(err)
					}
					workload["SourceSHA256"] = json.RawMessage(`"foreign"`)
					wire.Workload, _ = json.Marshal(workload)
				}
				candidate.document, err = json.Marshal(wire)
				if err != nil {
					t.Fatal(err)
				}
				candidate.documentSHA = backupHash(candidate.document)
			case "foreign source":
				candidate.sourceSHA = backupHash([]byte("other source"))
			case "old capacity":
				candidate.currentGiB++
			case "synthetic increment":
				candidate.newGiB++
			case "receipt hash":
				candidate.documentSHA = backupHash([]byte("other receipt"))
			case "subtotal":
				candidate.baselineMicros++
			case "wrong compute":
				var wire diskGrowthMonthlyWire
				if json.Unmarshal(candidate.document, &wire) != nil {
					t.Fatal("fixture")
				}
				var infra map[string]json.RawMessage
				if json.Unmarshal(wire.Components[0].Receipt, &infra) != nil {
					t.Fatal("fixture infrastructure")
				}
				var current []map[string]json.RawMessage
				if json.Unmarshal(infra["Current"], &current) != nil {
					t.Fatal("fixture components")
				}
				current[0]["ResourceID"] = json.RawMessage(`"foreign"`)
				infra["Current"], _ = json.Marshal(current)
				wire.Components[0].Receipt, _ = json.Marshal(infra)
				candidate.document, _ = json.Marshal(wire)
				candidate.documentSHA = backupHash(candidate.document)
			case "reallocated compute":
				candidate.infrastructure = append([]InfrastructureCost(nil), candidate.infrastructure...)
				candidate.infrastructure[0].micros++
			case "stale":
				at = now.Add(observation.MaxEvidenceLifetime + time.Nanosecond)
			case "expired":
				at = candidate.validUntil
			}
			if result, err := prepareOriginalVMMaintenanceCost(b, candidate, at); err == nil || result.RunningJSON() != nil {
				t.Fatal("uncovered or drifted price accepted", fault)
			}
		})
	}
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	c.clock = func() time.Time { return now }
	invalid := *b
	recovery := *b.recovery
	recovery.validUntil = now
	invalid.recovery = &recovery
	if _, err := c.readOriginalVMMaintenanceCost(context.Background(), &invalid, u, month); err == nil || len(commandLog(t, sdk)) != 0 {
		t.Fatal("expired recovery history dispatched pricing reads")
	}
	if _, err := (*ReadClient)(nil).readOriginalVMMaintenanceCost(context.Background(), b, u, month); err == nil {
		t.Fatal("nil read client admitted")
	}
}
