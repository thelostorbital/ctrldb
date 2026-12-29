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

const MaxStorageForecastBytes = 16 << 10

type storageForecastBucketWire struct {
	ResourceID       string `json:"resourceId"`
	LiveBytes        *int64 `json:"liveBytes"`
	NoncurrentBytes  *int64 `json:"noncurrentBytes"`
	SoftDeletedBytes *int64 `json:"softDeletedBytes"`
	ClassAOperations *int64 `json:"classAOperations"`
	ClassBOperations *int64 `json:"classBOperations"`
}
type storageForecastWire struct {
	Schema     string                      `json:"schema"`
	PlanSHA256 string                      `json:"planSha256"`
	Seconds    *int64                      `json:"seconds"`
	Buckets    []storageForecastBucketWire `json:"buckets"`
}
type StorageForecastBucket struct {
	ResourceID string
	Usage      pricing.RegionalStandardStorageUsage
}

// StorageForecast is an explicit, complete set of four bucket assumptions for
// one saved plan and interval. It is not observed usage or approval to deploy.
type StorageForecast struct {
	planHash string
	seconds  int64
	buckets  []StorageForecastBucket
	document []byte
}

func (f StorageForecast) JSON() []byte { return bytes.Clone(f.document) }
func (f StorageForecast) Buckets() []StorageForecastBucket {
	return append([]StorageForecastBucket(nil), f.buckets...)
}
func (f StorageForecast) ForPlan(plan Plan, seconds int64, at time.Time) bool {
	r, err := plan.Review(at)
	return err == nil && r.Validity == "current" && len(f.document) > 0 && len(f.buckets) == 4 && f.planHash == r.DocumentSHA256 && f.seconds == seconds
}

// ParseStorageForecast requires every integer explicitly, including zeros.
// Keys are case-sensitive; duplicate/unknown keys, nulls, partial bucket sets,
// negative counts and reuse with another plan are refused. Input whitespace and
// bucket order are normalized, without changing the meaning of any assumption.
func ParseStorageForecast(raw []byte, plan Plan, at time.Time) (StorageForecast, error) {
	fail := func() (StorageForecast, error) {
		return StorageForecast{}, rejected("invalid or mismatched storage forecast")
	}
	if len(raw) == 0 || len(raw) > MaxStorageForecastBytes || !utf8.Valid(raw) || !json.Valid(raw) || !storageForecastTokens(raw) {
		return fail()
	}
	var wire storageForecastWire
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&wire) != nil || wire.Schema != "StorageForecastV1" || wire.Seconds == nil || *wire.Seconds <= 0 || len(wire.Buckets) != 4 {
		return fail()
	}
	review, err := plan.Review(at)
	if err != nil || review.Validity != "current" || wire.PlanSHA256 != review.DocumentSHA256 {
		return fail()
	}
	profiles, err := plan.StorageProfiles(at)
	if err != nil {
		return fail()
	}
	byID := map[string]storageForecastBucketWire{}
	for _, b := range wire.Buckets {
		if b.ResourceID == "" || b.LiveBytes == nil || b.NoncurrentBytes == nil || b.SoftDeletedBytes == nil || b.ClassAOperations == nil || b.ClassBOperations == nil {
			return fail()
		}
		if _, exists := byID[b.ResourceID]; exists {
			return fail()
		}
		byID[b.ResourceID] = b
	}
	var buckets []StorageForecastBucket
	wire.Buckets = nil
	for _, p := range profiles {
		b, ok := byID[p.ResourceID]
		if !ok {
			return fail()
		}
		u := pricing.RegionalStandardStorageUsage{Seconds: *wire.Seconds, LiveBytes: *b.LiveBytes, NoncurrentBytes: *b.NoncurrentBytes, SoftDeletedBytes: *b.SoftDeletedBytes, ClassAOperations: *b.ClassAOperations, ClassBOperations: *b.ClassBOperations}
		if _, _, err := u.BaseQuantity(pricing.RegionalStandardCapacity); err != nil {
			return fail()
		}
		buckets = append(buckets, StorageForecastBucket{p.ResourceID, u})
		wire.Buckets = append(wire.Buckets, b)
	}
	canonical, err := json.Marshal(wire)
	if err != nil {
		return fail()
	}
	return StorageForecast{wire.PlanSHA256, *wire.Seconds, buckets, canonical}, nil
}

// Bound nesting and object keys before typed decoding, which otherwise accepts
// duplicate and case-insensitive field names. Null is never an explicit count.
func storageForecastTokens(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	allowed := map[string]bool{"schema": true, "planSha256": true, "seconds": true, "buckets": true, "resourceId": true, "liveBytes": true, "noncurrentBytes": true, "softDeletedBytes": true, "classAOperations": true, "classBOperations": true}
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 3 {
			return false
		}
		token, err := d.Token()
		if err != nil || token == nil {
			return false
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return true
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				name, ok := key.(string)
				if err != nil || !ok || !allowed[name] || seen[name] {
					return false
				}
				seen[name] = true
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case '[':
			count := 0
			for d.More() {
				count++
				if count > 4 || !value(depth+1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		default:
			return false
		}
	}
	if !value(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
