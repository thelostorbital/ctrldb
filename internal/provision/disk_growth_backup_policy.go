// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"time"
)

// DiskGrowthBackupPolicy describes configured work, not observed backup sizes,
// successful runs or a maximum workload. Catch-up, manual work and retries may
// require larger forecasts. Original plan validity is never extended.
type DiskGrowthBackupPolicy struct {
	DailyTimeUTC       string
	JitterMinutes      int
	MinimumBaseBackups int64
	PITREnabled        bool
	PITRSpanMinutes    int64
}

func (p Plan) DiskGrowthBackupPolicy(month, approvedAt time.Time) (DiskGrowthBackupPolicy, error) {
	fail := func() (DiskGrowthBackupPolicy, error) {
		return DiskGrowthBackupPolicy{}, rejected("disk growth backup forecast requires the original daily backup policy and UTC month")
	}
	if !growthUTC(month) || !growthUTC(approvedAt) || month.Day() != 1 || month.Hour() != 0 || month.Minute() != 0 || month.Second() != 0 || month.Nanosecond() != 0 {
		return fail()
	}
	r, err := p.Review(approvedAt)
	if err != nil || r.Validity != "current" {
		return fail()
	}
	c, err := sourceConfiguration(p)
	if err != nil {
		return fail()
	}
	daily, jitter := c.BackupSchedule()
	var manifest struct {
		Spec struct {
			PBM struct {
				PITR struct {
					Enabled bool  `json:"enabled"`
					Span    int64 `json:"oplogSpanMin"`
				} `json:"pitr"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil || manifest.Spec.PBM.PITR.Span < 1 {
		return fail()
	}
	days := int64(month.AddDate(0, 1, 0).Sub(month) / (24 * time.Hour))
	if days < 28 || days > 31 {
		return fail()
	}
	return DiskGrowthBackupPolicy{daily, jitter, days, manifest.Spec.PBM.PITR.Enabled, manifest.Spec.PBM.PITR.Span}, nil
}
