// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package vmmaintenance

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
)

const MaxProviderBoundaryBytes = 4096

// ProviderBoundary records fresh provider-only checks while the original host
// session holds automation exclusion. The reviewed successful isolated restore
// must still have its protected recovery route. This receipt does not establish
// current host quiescence, authenticate its sender, or authorize a stop alone.
type ProviderBoundary struct {
	Schema                   string    `json:"schema"`
	HistorySHA256            string    `json:"historySHA256"`
	ApprovalSHA256           string    `json:"approvalSHA256"`
	RecoverySHA256           string    `json:"recoverySHA256"`
	RecoveryRouteSHA256      string    `json:"recoveryRouteSHA256"`
	RecoveryProtectionSHA256 string    `json:"recoveryProtectionSHA256"`
	ComputeSHA256            string    `json:"computeSHA256"`
	CostComparisonSHA256     string    `json:"costComparisonSHA256"`
	ObservedAt               time.Time `json:"observedAt"`
	CompletedAt              time.Time `json:"completedAt"`
	ValidUntil               time.Time `json:"validUntil"`
}

func (v ProviderBoundary) ValidAt(now time.Time) bool {
	if v.Schema != "OriginalVMMaintenanceProviderBoundaryV1" || now.IsZero() || now.Location() != time.UTC ||
		v.ObservedAt.IsZero() || v.ObservedAt.Location() != time.UTC || v.CompletedAt.IsZero() || v.CompletedAt.Location() != time.UTC ||
		v.ValidUntil.IsZero() || v.ValidUntil.Location() != time.UTC || v.CompletedAt.Before(v.ObservedAt) || now.Before(v.CompletedAt) ||
		!now.Before(v.ValidUntil) || v.ValidUntil.After(v.ObservedAt.Add(5*time.Minute)) || v.ValidUntil.After(v.CompletedAt.Add(time.Minute)) {
		return false
	}
	for _, value := range []string{v.HistorySHA256, v.ApprovalSHA256, v.RecoverySHA256, v.RecoveryRouteSHA256,
		v.RecoveryProtectionSHA256, v.ComputeSHA256, v.CostComparisonSHA256} {
		if !routeHashPattern.MatchString(value) {
			return false
		}
	}
	return true
}

func (v ProviderBoundary) Matches(history, approval, recovery string, now time.Time) bool {
	return v.ValidAt(now) && v.HistorySHA256 == history && v.ApprovalSHA256 == approval && v.RecoverySHA256 == recovery
}

func ParseProviderBoundary(raw []byte, now time.Time) (ProviderBoundary, error) {
	fail := func() (ProviderBoundary, error) {
		return ProviderBoundary{}, errors.New("invalid VM maintenance provider boundary")
	}
	if len(raw) == 0 || len(raw) > MaxProviderBoundaryBytes {
		return fail()
	}
	var v ProviderBoundary
	if json.Unmarshal(raw, &v) != nil {
		return fail()
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) || !v.ValidAt(now) {
		return fail()
	}
	return v, nil
}
