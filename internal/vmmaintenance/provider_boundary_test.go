// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package vmmaintenance

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestProviderBoundaryRequiresCanonicalFreshApprovedEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	v := ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: strings.Repeat("a", 64), ApprovalSHA256: strings.Repeat("b", 64),
		RecoverySHA256: strings.Repeat("c", 64), RecoveryRouteSHA256: strings.Repeat("d", 64), RecoveryProtectionSHA256: strings.Repeat("e", 64),
		ComputeSHA256: strings.Repeat("f", 64), CostComparisonSHA256: strings.Repeat("1", 64), ObservedAt: now.Add(-time.Second), CompletedAt: now, ValidUntil: now.Add(time.Minute)}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseProviderBoundary(raw, now)
	if err != nil || got != v || !got.Matches(v.HistorySHA256, v.ApprovalSHA256, v.RecoverySHA256, now) ||
		got.Matches(v.HistorySHA256, v.ApprovalSHA256, strings.Repeat("0", 64), now) || got.ValidAt(v.ValidUntil) {
		t.Fatal("provider boundary binding or expiry incorrect", err)
	}
	for name, alter := range map[string]func(*ProviderBoundary){
		"missing protection": func(v *ProviderBoundary) { v.RecoveryProtectionSHA256 = "" },
		"invalid price":      func(v *ProviderBoundary) { v.CostComparisonSHA256 = "bad" },
		"future":             func(v *ProviderBoundary) { v.CompletedAt = now.Add(time.Second) },
		"reversed":           func(v *ProviderBoundary) { v.CompletedAt = v.ObservedAt.Add(-time.Second) },
		"long final window":  func(v *ProviderBoundary) { v.ValidUntil = now.Add(time.Minute + time.Second) },
		"long read window":   func(v *ProviderBoundary) { v.ObservedAt = now.Add(-5 * time.Minute) },
		"not UTC":            func(v *ProviderBoundary) { v.ObservedAt = v.ObservedAt.In(time.FixedZone("offset", 3600)) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := v
			alter(&bad)
			raw, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := ParseProviderBoundary(raw, now); err == nil || result != (ProviderBoundary{}) {
				t.Fatal("invalid boundary accepted")
			}
		})
	}
	for _, bad := range [][]byte{append(append([]byte(nil), raw...), '\n'), append([]byte(`{"unknown":1,`), raw[1:]...),
		append([]byte(`{"schema":"OriginalVMMaintenanceProviderBoundaryV1",`), raw[1:]...), make([]byte, MaxProviderBoundaryBytes+1)} {
		if result, err := ParseProviderBoundary(bad, now); err == nil || result != (ProviderBoundary{}) {
			t.Fatal("noncanonical boundary accepted")
		}
	}
}
