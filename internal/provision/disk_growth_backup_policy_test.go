// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"testing"
	"time"
)

func TestDiskGrowthBackupPolicyCountsCalendarDaysWithoutRenewal(t *testing.T) {
	request, _ := costUsageFixture(t, "e2-standard-2", false)
	p, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	original := p.JSON()
	for _, tc := range []struct {
		year  int
		month time.Month
		days  int64
	}{{2026, time.February, 28}, {2028, time.February, 29}, {2026, time.April, 30}, {2026, time.October, 31}} {
		month := time.Date(tc.year, tc.month, 1, 0, 0, 0, 0, time.UTC)
		got, err := p.DiskGrowthBackupPolicy(month, request.Now)
		if err != nil || got.MinimumBaseBackups != tc.days || got.DailyTimeUTC != "01:00" || got.JitterMinutes != 10 || !got.PITREnabled || got.PITRSpanMinutes <= 0 {
			t.Fatal("policy mismatch", got, err)
		}
	}
	month := time.Date(request.Now.Year(), request.Now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for _, bad := range []time.Time{time.Time{}, month.Add(time.Second), month.AddDate(0, 0, 1), month.In(time.FixedZone("offset", 3600))} {
		if _, e := p.DiskGrowthBackupPolicy(bad, request.Now); e == nil {
			t.Fatal("invalid month accepted")
		}
	}
	if _, e := p.DiskGrowthBackupPolicy(month, request.Now.AddDate(0, 1, 0)); e == nil {
		t.Fatal("expired original approval accepted")
	}
	if _, e := (Plan{}).DiskGrowthBackupPolicy(month, request.Now); e == nil {
		t.Fatal("missing plan accepted")
	}
	if !bytes.Equal(original, p.JSON()) {
		t.Fatal("old plan modified")
	}
}
