// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"time"
	"unicode/utf8"
)

const MaxBackupGrowthForecastBytes = 4096

type backupGrowthWire struct {
	Schema             string `json:"schema"`
	PlanSHA256         string `json:"planSha256"`
	Seconds            int64  `json:"seconds"`
	StartingHomeBytes  int64  `json:"startingHomeBytes"`
	StartingDRBytes    int64  `json:"startingDRBytes"`
	BaseBackupCount    int64  `json:"baseBackupCount"`
	BytesPerBaseBackup int64  `json:"bytesPerBaseBackup"`
	PITRBytes          int64  `json:"pitrBytes"`
	OtherNewBytes      int64  `json:"otherNewBytes"`
}

// BackupGrowthForecast projects retained Standard backup capacity without any
// deletion credit. Quantities are explicit assumptions, not observed PBM state,
// proof of continuity, a deletion preview or an enforced storage limit.
type BackupGrowthForecast struct {
	wire                                        backupGrowthWire
	newBytes, homeBytes, drBytes, minimumWrites int64
	document                                    []byte
}

func (f BackupGrowthForecast) JSON() []byte                  { return bytes.Clone(f.document) }
func (f BackupGrowthForecast) NewBytes() int64               { return f.newBytes }
func (f BackupGrowthForecast) MinimumHomeBytes() int64       { return f.homeBytes }
func (f BackupGrowthForecast) MinimumDRBytes() int64         { return f.drBytes }
func (f BackupGrowthForecast) MinimumWritesPerBucket() int64 { return f.minimumWrites }
func (f BackupGrowthForecast) ForPlan(p Plan, seconds int64, at time.Time) bool {
	r, err := p.Review(at)
	return err == nil && r.Validity == "current" && len(f.document) > 0 && f.wire.PlanSHA256 == r.DocumentSHA256 && f.wire.Seconds == seconds
}
func ParseBackupGrowthForecast(raw []byte, p Plan, at time.Time) (BackupGrowthForecast, error) {
	fail := func() (BackupGrowthForecast, error) {
		return BackupGrowthForecast{}, rejected("invalid or mismatched backup growth forecast")
	}
	if len(raw) == 0 || len(raw) > MaxBackupGrowthForecastBytes || !utf8.Valid(raw) || !json.Valid(raw) {
		return fail()
	}
	if _, ok := exactForecastObject(raw, "schema", "planSha256", "seconds", "startingHomeBytes", "startingDRBytes", "baseBackupCount", "bytesPerBaseBackup", "pitrBytes", "otherNewBytes"); !ok {
		return fail()
	}
	var w backupGrowthWire
	if json.Unmarshal(raw, &w) != nil || w.Schema != "BackupGrowthForecastV1" || w.Seconds <= 0 {
		return fail()
	}
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" || w.PlanSHA256 != r.DocumentSHA256 {
		return fail()
	}
	for _, n := range []int64{w.StartingHomeBytes, w.StartingDRBytes, w.BaseBackupCount, w.BytesPerBaseBackup, w.PITRBytes, w.OtherNewBytes} {
		if n < 0 {
			return fail()
		}
	}
	if w.BaseBackupCount > 0 && (w.BytesPerBaseBackup == 0 || w.BaseBackupCount > math.MaxInt64/w.BytesPerBaseBackup) {
		return fail()
	}
	n := w.BaseBackupCount * w.BytesPerBaseBackup
	for _, extra := range []int64{w.PITRBytes, w.OtherNewBytes} {
		if n > math.MaxInt64-extra {
			return fail()
		}
		n += extra
	}
	if n > math.MaxInt64-w.StartingHomeBytes || n > math.MaxInt64-w.StartingDRBytes {
		return fail()
	}
	writes := w.BaseBackupCount
	for _, extra := range []int64{w.PITRBytes, w.OtherNewBytes} {
		if extra > 0 {
			if writes == math.MaxInt64 {
				return fail()
			}
			writes++
		}
	}
	canonical, err := json.Marshal(w)
	if err != nil {
		return fail()
	}
	return BackupGrowthForecast{w, n, w.StartingHomeBytes + n, w.StartingDRBytes + n, writes, canonical}, nil
}

// CoveredBy requires end-of-interval capacity to be charged for the whole
// interval in both backup buckets, plus at least one DR copy of all new bytes.
// Existing live/noncurrent/soft-deleted bytes are retained; policy durations and
// holds never imply deletion. Retries, multiple objects per backup, reads/lists,
// extra versions and already-pending copies require larger explicit forecasts.
func (f BackupGrowthForecast) CoveredBy(p Plan, storage StorageForecast, seconds, copyBytes int64, at time.Time) bool {
	if !f.ForPlan(p, seconds, at) || !storage.ForPlan(p, seconds, at) || copyBytes < f.newBytes {
		return false
	}
	count := 0
	for _, b := range storage.Buckets() {
		minimum := int64(0)
		switch b.ResourceID {
		case "backup":
			minimum = f.homeBytes
		case "dr-backup":
			minimum = f.drBytes
		default:
			continue
		}
		capacity := new(big.Int).Add(big.NewInt(b.Usage.LiveBytes), big.NewInt(b.Usage.NoncurrentBytes))
		capacity.Add(capacity, big.NewInt(b.Usage.SoftDeletedBytes))
		if capacity.Cmp(big.NewInt(minimum)) < 0 || b.Usage.ClassAOperations < f.minimumWrites {
			return false
		}
		count++
	}
	return count == 2
}
