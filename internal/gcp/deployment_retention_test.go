// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/pricing"
	"github.com/thelostorbital/ctrldb/internal/retention"
)

func TestRetentionReportBindsCostUsageAndPolicy(t *testing.T) {
	catalog, at := storageCostCatalog(t, nil)
	policy := retention.Policy{DailyDays: 7, WeeklyWeeks: 4, MonthlyMonths: 12, VerificationMaxAgeDays: 7}
	p, err := retention.Build(policy, retention.Snapshot{Prefix: "example/pbm", ObservedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	r := DeploymentRetention{Schema: "DeploymentRetentionV1", Environment: "staging", Project: "example-project", OperationID: "op-1111111111111111", ObservedAt: at, ValidUntil: at.Add(time.Minute), Policy: policy, Preview: p, ForecastSeconds: 86400, NewBytesPerBucket: 123, Limitations: []string{"informational"}}
	usage := pricing.RegionalStandardStorageUsage{Seconds: r.ForecastSeconds, LiveBytes: 1123, NoncurrentBytes: 200, SoftDeletedBytes: 300}
	cost, err := catalog.PriceRegionalStandardStorage(usage, at)
	if err != nil {
		t.Fatal(err)
	}
	amount, err := cost.Micros(at)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"example-backup", "example-dr"} {
		r.Buckets = append(r.Buckets, RetentionBucketSummary{Name: name, Generation: "123", Location: "us-central1", ObjectGenerations: 3, LiveBytes: 1000, NoncurrentBytes: 200, SoftDeletedBytes: 300, SoftDeletedComplete: true, ForecastCost: cost.JSON(), ForecastMicros: &amount})
	}
	if !r.FreshAt(at) {
		t.Fatal("real cost output refused")
	}
	for _, fault := range []string{"usage", "amount", "expiry", "negative", "overflow", "count", "soft", "policy"} {
		t.Run(fault, func(t *testing.T) {
			copy := r
			copy.Buckets = append([]RetentionBucketSummary(nil), r.Buckets...)
			switch fault {
			case "usage":
				copy.NewBytesPerBucket++
			case "amount":
				wrong := amount + 1
				copy.Buckets[0].ForecastMicros = &wrong
			case "expiry":
				copy.ValidUntil = at.Add(observation.MaxEvidenceLifetime + time.Minute)
			case "negative":
				copy.Buckets[0].LiveBytes = -1
			case "overflow":
				copy.Buckets[0].LiveBytes = math.MaxInt64
			case "count":
				copy.Buckets[0].HeldObjectGenerations = 4
			case "soft":
				copy.Buckets[0].SoftDeletedComplete = false
			case "policy":
				copy.Policy.DailyDays++
			}
			if copy.FreshAt(at) {
				t.Fatal("inconsistent report accepted")
			}
		})
	}
}

func TestRetentionSummaryCountsAllBilledStatesAndRejectsOverflow(t *testing.T) {
	_, s, at := retentionStorageFixture()
	live := s.Objects[0]
	live.TemporaryHold = true
	old, soft := live, live
	old.TimeDeleted = at.Add(-time.Hour).Format(time.RFC3339Nano)
	soft.SoftDeleteTime = old.TimeDeleted
	s.Objects = []retentionObject{live, old, soft}
	b, err := summarizeRetentionStorage(s, at)
	if err != nil || b.LiveBytes != 10 || b.NoncurrentBytes != 10 || b.SoftDeletedBytes != 10 || b.HeldObjectGenerations != 3 || b.CreatedLast24HoursBytes != 30 {
		t.Fatal(b, err)
	}
	s.Objects[0].Size = "9223372036854775807"
	if _, err := summarizeRetentionStorage(s, at); err == nil {
		t.Fatal("overflow accepted")
	}
}

func retentionRecordsFixture(t *testing.T) (control.StateDirectory, string, time.Time) {
	t.Helper()
	dir, op, at := statusRecordsFixture(t)
	s, err := readStatusRecords(dir, op, at)
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Spec struct {
			PBM struct {
				Bucket      string
				Replication struct {
					Bucket string `json:"drBucket"`
				}
			}
		}
	}
	if json.Unmarshal(s.verify.configuration.Manifest().JSON(), &manifest) != nil {
		t.Fatal("manifest")
	}
	put := func(name string, value any) {
		raw, e := json.Marshal(value)
		if e != nil || os.WriteFile(filepath.Join(dir.Path(), name), raw, 0600) != nil {
			t.Fatal("write fixture", name)
		}
	}
	for i, step := range []string{"backup", "dr-backup"} {
		name := manifest.Spec.PBM.Bucket
		if i == 1 {
			name = manifest.Spec.PBM.Replication.Bucket
		}
		result := struct {
			Bucket   control.BucketDescriptor
			Settings json.RawMessage
		}{control.BucketDescriptor{Identity: control.BucketIdentity{Name: name, Project: s.verify.approval.Scope().Project, Location: "us-central1"}, Generation: int64(123 + i), TimeCreated: at.Add(-2 * time.Minute)}, json.RawMessage(`{}`)}
		proof := struct {
			Schema, RequestID string
			Result            any
			Dependencies      json.RawMessage
			ObservedAt        time.Time
		}{"DeploymentBackupStorageVerifiedV1", "11111111-1111-4111-8111-111111111111", result, json.RawMessage(`{}`), at.Add(-time.Minute)}
		put("deployment-"+step+"-"+op+"-"+step+".verified.json", struct {
			Schema, RequestID string
			Proof             any
			Ownership         json.RawMessage
		}{proof.Schema, proof.RequestID, proof, json.RawMessage(`{}`)})
	}
	c := s.verify.configuration
	put("deployment-host-enrollment-"+op+".guest.json", hosttransport.GuestIdentity{Schema: "HostGuestIdentityV1", Project: c.Project(), Instance: c.Instance(), InstanceID: s.instance.ID, PrivateAddress: c.PrivateAddress(), Zone: "projects/" + c.Project() + "/zones/" + c.Zone(), Hostname: c.Instance() + ".c." + c.Project() + ".internal"})
	return dir, op, at
}

func TestRetentionRecordsBindOriginalPairAndDetectDrift(t *testing.T) {
	dir, op, at := retentionRecordsFixture(t)
	r, err := readRetentionRecords(dir, op, at)
	if err != nil || r.targets[0].Generation != "123" || r.targets[1].Generation != "124" || r.member == "" || len(r.policy.Holds) != 2 {
		t.Fatal("original pair refused", err)
	}
	file := filepath.Join(dir.Path(), "deployment-dr-backup-"+op+"-dr-backup.verified.json")
	if os.WriteFile(file, []byte(`{}`), 0600) != nil {
		t.Fatal("replace fixture")
	}
	if r.status.unchanged(dir) {
		t.Fatal("DR evidence change ignored")
	}
}

func TestRetentionRecordsRejectForeignAndCorruptEvidence(t *testing.T) {
	for _, fault := range []string{"missing", "unknown", "duplicate", "generation", "project", "future", "request", "guest"} {
		t.Run(fault, func(t *testing.T) {
			dir, op, at := retentionRecordsFixture(t)
			file := filepath.Join(dir.Path(), "deployment-backup-"+op+"-backup.verified.json")
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if json.Unmarshal(raw, &doc) != nil {
				t.Fatal("fixture")
			}
			proof := doc["Proof"].(map[string]any)
			bucket := proof["Result"].(map[string]any)["Bucket"].(map[string]any)
			switch fault {
			case "missing":
				if os.Remove(file) != nil {
					t.Fatal("remove")
				}
			case "unknown":
				doc["unexpected"] = true
			case "duplicate":
				raw = append([]byte(`{"Schema":"DeploymentBackupStorageVerifiedV1",`), raw[1:]...)
			case "generation":
				bucket["Generation"] = 0
			case "project":
				bucket["Identity"].(map[string]any)["project"] = "other-project"
			case "future":
				proof["ObservedAt"] = at.Add(time.Hour)
			case "request":
				proof["RequestID"] = "22222222-2222-4222-8222-222222222222"
			case "guest":
				file = filepath.Join(dir.Path(), "deployment-host-enrollment-"+op+".guest.json")
				doc = map[string]any{"schema": "HostGuestIdentityV1", "instanceId": "111"}
			}
			if fault != "missing" {
				if fault != "duplicate" {
					raw, _ = json.Marshal(doc)
				}
				if os.WriteFile(file, raw, 0600) != nil {
					t.Fatal("write")
				}
			}
			if _, err := readRetentionRecords(dir, op, at); err == nil {
				t.Fatal("unsafe records accepted")
			}
		})
	}
}
