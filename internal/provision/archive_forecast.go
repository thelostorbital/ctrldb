// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"io"
	"time"
	"unicode/utf8"
)

const MaxArchiveForecastBytes = 4096

type archiveForecastWire struct {
	Schema     string `json:"schema"`
	PlanSHA256 string `json:"planSha256"`
	pricing.RegionalArchiveUsage
}

// AuditArchiveForecast is explicit Archive usage for one audit policy and
// interval. Standard usage must be forecast separately without double counting.
// The early-deletion cohort is an accounting assumption, never deletion consent.
type AuditArchiveForecast struct {
	planHash string
	usage    pricing.RegionalArchiveUsage
	document []byte
}

func (f AuditArchiveForecast) JSON() []byte                        { return bytes.Clone(f.document) }
func (f AuditArchiveForecast) Usage() pricing.RegionalArchiveUsage { return f.usage }
func (f AuditArchiveForecast) ForPlan(p Plan, seconds int64, at time.Time) bool {
	r, err := p.Review(at)
	return err == nil && r.Validity == "current" && len(f.document) > 0 && f.planHash == r.DocumentSHA256 && f.usage.Seconds == seconds
}

// ParseAuditArchiveForecast requires all fields, including zero quantities.
// Flat exact-case keys avoid ambiguous aliases, duplicates and nested input.
func ParseAuditArchiveForecast(raw []byte, p Plan, at time.Time) (AuditArchiveForecast, error) {
	fail := func() (AuditArchiveForecast, error) {
		return AuditArchiveForecast{}, rejected("invalid or mismatched audit Archive forecast")
	}
	if len(raw) == 0 || len(raw) > MaxArchiveForecastBytes || !utf8.Valid(raw) || !json.Valid(raw) {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return fail()
	}
	keys := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || keys[key] {
			return fail()
		}
		keys[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return fail()
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return fail()
	}
	if _, err := d.Token(); err != io.EOF {
		return fail()
	}
	var w archiveForecastWire
	if json.Unmarshal(raw, &w) != nil || w.Schema != "AuditArchiveForecastV1" {
		return fail()
	}
	canonical, err := json.Marshal(w)
	if err != nil {
		return fail()
	}
	var expected map[string]json.RawMessage
	if json.Unmarshal(canonical, &expected) != nil || len(keys) != len(expected) {
		return fail()
	}
	for k := range keys {
		if _, ok := expected[k]; !ok {
			return fail()
		}
	}
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" || w.PlanSHA256 != r.DocumentSHA256 {
		return fail()
	}
	audit, err := p.AuditBucketRequest(at)
	if err != nil || audit.RetentionAfterOwnership.ArchiveAfterDays <= 0 {
		return fail()
	}
	if _, _, err := w.BaseQuantity(pricing.RegionalArchiveCapacity); err != nil {
		return fail()
	}
	return AuditArchiveForecast{w.PlanSHA256, w.RegionalArchiveUsage, canonical}, nil
}
