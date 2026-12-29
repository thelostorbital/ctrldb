// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func diskGrowthReviewFixture(t *testing.T) DiskGrowthReview {
	t.Helper()
	request, _ := requestFixture(t)
	p, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	c := request.Configuration
	at := request.Now.Add(time.Minute)
	until := at.Add(20 * time.Minute)
	identity := func(name, id string) DiskGrowthIdentity {
		return DiskGrowthIdentity{Name: name, ID: id, CreatedAt: request.Now.Add(time.Second)}
	}
	return DiskGrowthReview{
		Schema: "DiskGrowthReviewV1", Account: request.Account, Project: c.Project(), ProjectNumber: "123456789012", Environment: c.Environment(),
		ApplyOperationID: "op-0000000000000001", OperationID: "op-0000000000000002", ApplyApprovalSHA256: strings.Repeat("a", 64), ApplyApprovedAt: request.Now, ApplyPlan: p.JSON(),
		Zone: c.Zone(), Instance: identity(c.Instance(), "1001"), BootDisk: identity(c.Instance()+"-boot", "2001"), DataDisk: identity(c.DataDisk(), "2002"),
		BootSizeGiB: 20, BootType: "pd-balanced", DataType: "pd-balanced", OldSizeGiB: 100, NewSizeGiB: 200, DeviceName: "mongodb-data", Stack: "/opt/ctrldb", MountPoint: "/var/lib/mongodb", FilesystemUUID: "11111111-2222-4333-8444-555555555555", OriginalVolumeSHA256: strings.Repeat("b", 64),
		RecoveryOperationID: "op-0000000000000003", RecoverySHA256: strings.Repeat("c", 64),
		Cost:         DiskGrowthCost{Currency: "USD", Month: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), Seconds: 30 * 86400, CurrentMonthlyMicros: 1000000, IncrementMonthlyMicros: 100000, TotalMonthlyMicros: 1100000, CurrentForecastSHA256: strings.Repeat("d", 64), IncrementForecastSHA256: strings.Repeat("e", 64), ObservedAt: at, ValidUntil: until},
		Irreversible: true, RecurringCharge: true, CreatedAt: at, ValidUntil: until,
	}
}

func diskGrowthBytes(t *testing.T, r DiskGrowthReview) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDiskGrowthReviewBindsExpansionAndRejectsUnsafeProposals(t *testing.T) {
	r := diskGrowthReviewFixture(t)
	raw := diskGrowthBytes(t, r)
	parsed, err := ParseDiskGrowthReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.ValidAt(r.CreatedAt) || parsed.ValidAt(r.ValidUntil) || parsed.ValidAt(r.CreatedAt.Add(-time.Nanosecond)) {
		t.Fatal("review lifetime")
	}
	if hash, err := parsed.SHA256(); err != nil || len(hash) != 64 {
		t.Fatal("review digest", err)
	}
	for name, edit := range map[string]func(*DiskGrowthReview){
		"shrink":               func(v *DiskGrowthReview) { v.NewSizeGiB = 99 },
		"same size":            func(v *DiskGrowthReview) { v.NewSizeGiB = v.OldSizeGiB },
		"oversize":             func(v *DiskGrowthReview) { v.NewSizeGiB = 65537 },
		"old below manifest":   func(v *DiskGrowthReview) { v.OldSizeGiB = 99 },
		"missing growth chain": func(v *DiskGrowthReview) { v.OldSizeGiB = 101 },
		"unneeded growth chain": func(v *DiskGrowthReview) {
			v.PreviousGrowthOperationID = "op-0000000000000004"
			v.PreviousGrowthSHA256 = strings.Repeat("f", 64)
		},
		"wrong boot":             func(v *DiskGrowthReview) { v.BootSizeGiB++ },
		"wrong data type":        func(v *DiskGrowthReview) { v.DataType = "pd-ssd" },
		"foreign project":        func(v *DiskGrowthReview) { v.Project = "foreign-project" },
		"foreign account":        func(v *DiskGrowthReview) { v.Account = "other@example.invalid" },
		"foreign zone":           func(v *DiskGrowthReview) { v.Zone = "us-central1-b" },
		"foreign disk":           func(v *DiskGrowthReview) { v.DataDisk.Name = "foreign-disk" },
		"same disk":              func(v *DiskGrowthReview) { v.DataDisk.ID = v.BootDisk.ID },
		"numeric overflow":       func(v *DiskGrowthReview) { v.DataDisk.ID = "18446744073709551616" },
		"numeric alias":          func(v *DiskGrowthReview) { v.DataDisk.ID = "02002" },
		"future identity":        func(v *DiskGrowthReview) { v.DataDisk.CreatedAt = v.CreatedAt.Add(time.Second) },
		"predates apply":         func(v *DiskGrowthReview) { v.DataDisk.CreatedAt = v.ApplyApprovedAt.Add(-time.Second) },
		"wrong device":           func(v *DiskGrowthReview) { v.DeviceName = "foreign-device" },
		"wrong mount":            func(v *DiskGrowthReview) { v.MountPoint = "/srv/other" },
		"wrong stack":            func(v *DiskGrowthReview) { v.Stack = "/opt/ctrldb-other" },
		"zero UUID":              func(v *DiskGrowthReview) { v.FilesystemUUID = "00000000-0000-0000-0000-000000000000" },
		"no volume record":       func(v *DiskGrowthReview) { v.OriginalVolumeSHA256 = "" },
		"no recovery":            func(v *DiskGrowthReview) { v.RecoverySHA256 = "" },
		"self recovery":          func(v *DiskGrowthReview) { v.RecoveryOperationID = v.OperationID },
		"same operation":         func(v *DiskGrowthReview) { v.OperationID = v.ApplyOperationID },
		"future apply":           func(v *DiskGrowthReview) { v.ApplyApprovedAt = v.CreatedAt },
		"extended validity":      func(v *DiskGrowthReview) { v.ValidUntil = v.CreatedAt.Add(DiskGrowthReviewValidity + time.Second) },
		"hidden irreversibility": func(v *DiskGrowthReview) { v.Irreversible = false },
		"hidden recurring cost":  func(v *DiskGrowthReview) { v.RecurringCharge = false },
		"wrong currency":         func(v *DiskGrowthReview) { v.Cost.Currency = "EUR" },
		"wrong month duration":   func(v *DiskGrowthReview) { v.Cost.Seconds++ },
		"wrong month":            func(v *DiskGrowthReview) { v.Cost.Month = v.Cost.Month.AddDate(0, -1, 0) },
		"invalid month start":    func(v *DiskGrowthReview) { v.Cost.Month = v.Cost.Month.Add(time.Second) },
		"wrong subtotal":         func(v *DiskGrowthReview) { v.Cost.TotalMonthlyMicros++ },
		"overflow": func(v *DiskGrowthReview) {
			v.Cost.CurrentMonthlyMicros = math.MaxInt64
			v.Cost.TotalMonthlyMicros = math.MinInt64
		},
		"ceiling exceeded": func(v *DiskGrowthReview) {
			v.Cost.CurrentMonthlyMicros = math.MaxInt64 - v.Cost.IncrementMonthlyMicros
			v.Cost.TotalMonthlyMicros = math.MaxInt64
		},
		"zero increment": func(v *DiskGrowthReview) {
			v.Cost.IncrementMonthlyMicros = 0
			v.Cost.TotalMonthlyMicros = v.Cost.CurrentMonthlyMicros
		},
		// Consent may outlast the quote (owner decision, 5 Dec 2026), but the
		// quote must still be valid when the review is created.
		"expired quote": func(v *DiskGrowthReview) { v.Cost.ValidUntil = v.CreatedAt },
		"stale quote": func(v *DiskGrowthReview) {
			v.Cost.ObservedAt = v.CreatedAt.Add(-observation.MaxEvidenceLifetime - time.Minute)
		},
		"future quote":     func(v *DiskGrowthReview) { v.Cost.ObservedAt = v.CreatedAt.Add(time.Second) },
		"missing forecast": func(v *DiskGrowthReview) { v.Cost.CurrentForecastSHA256 = "" },
	} {
		t.Run(name, func(t *testing.T) {
			v := diskGrowthReviewFixture(t)
			edit(&v)
			if _, err := ParseDiskGrowthReview(diskGrowthBytes(t, v)); err == nil {
				t.Fatal("unsafe proposal accepted")
			}
			if _, err := v.SHA256(); err == nil {
				t.Fatal("unsafe proposal hashed")
			}
			if v.ValidAt(v.CreatedAt) {
				t.Fatal("unsafe proposal current")
			}
		})
	}
	for _, bad := range [][]byte{append([]byte(" "), raw...), append(bytes.Clone(raw), []byte("{}")...), bytes.Replace(raw, []byte(`"schema":`), []byte(`"extra":null,"schema":`), 1), bytes.Replace(raw, []byte(`"newSizeGiB":200`), []byte(`"newSizeGiB":200,"newSizeGiB":200`), 1), bytes.Replace(raw, []byte(`"newSizeGiB"`), []byte(`"NewSizeGiB"`), 1)} {
		if _, err := ParseDiskGrowthReview(bad); err == nil {
			t.Fatal("ambiguous review accepted")
		}
	}
	r.OldSizeGiB = 150
	r.PreviousGrowthOperationID = "op-0000000000000004"
	r.PreviousGrowthSHA256 = strings.Repeat("f", 64)
	if _, err := ParseDiskGrowthReview(diskGrowthBytes(t, r)); err != nil {
		t.Fatal("subsequent growth review", err)
	}
}

func TestWriteDiskGrowthReviewFixture(t *testing.T) {
	raw := diskGrowthBytes(t, diskGrowthReviewFixture(t))
	path := "../control/testdata/disk-growth-review.json"
	if os.Getenv("CTRLDB_WRITE_FIXTURES") == "1" {
		if err := os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, committed) {
		t.Fatal("growth review fixture stale; regenerate with CTRLDB_WRITE_FIXTURES=1", err)
	}
}
