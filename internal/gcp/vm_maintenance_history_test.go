// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func originalMaintenanceFixture(t *testing.T) (*diskGrowthBasis, provision.VMMaintenanceReview, time.Time) {
	basis, review, now, _ := originalMaintenanceFixtureWithKey(t)
	return basis, review, now
}

func originalMaintenanceFixtureWithKey(t *testing.T) (*diskGrowthBasis, provision.VMMaintenanceReview, time.Time, ed25519.PrivateKey) {
	t.Helper()
	source, recoveryOp, now := growthRecoveryFixture(t)
	growthRecoveryProtection(t, source)
	growthInitialBucketRecords(t, source)
	key := growthOriginalBootRecords(t, source)
	growthOriginalSecretRecords(t, source)
	growthOriginalRouterRecords(t, source)
	basis, err := readDiskGrowthBasis(source.directory, source.approval.Scope().OperationID, recoveryOp, now)
	if err != nil {
		t.Fatal(err)
	}
	s := basis.source
	var plan struct{ Manifest json.RawMessage }
	if json.Unmarshal(s.plan.JSON(), &plan) != nil {
		t.Fatal("fixture plan")
	}
	manifest, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	created := now.Add(-time.Minute)
	until := now.Add(20 * time.Minute)
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	identity := func(v ComputeIdentity) vmmaintenance.Identity {
		return vmmaintenance.Identity{Name: v.Name, ID: v.ID, CreatedAt: v.CreatedAt.UTC()}
	}
	op := s.approval.Scope().OperationID
	review := provision.VMMaintenanceReview{
		Schema: "VMMaintenanceReviewV1", Action: "stop", Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number,
		Environment: s.approval.Scope().Environment, OperationID: "op-9999999999999999", ApplyOperationID: op,
		ApplyApprovalSHA256: s.approval.Scope().EnvelopeSHA256, ApplyApprovedAt: approvedAt(s.approval), ApplyPlan: s.plan.JSON(),
		PreviousOperationID: op, PreviousKind: "provision", PreviousCompletionSHA256: backupHash(s.files["deployment-storage-admission-"+op+".deployment-terminal-result.json"]),
		Zone: s.host.Zone, MachineType: configuration.MachineType(), Instance: identity(s.host.Instance),
		BootDisk: identity(s.host.Boot.ComputeIdentity), DataDisk: identity(s.host.Data.ComputeIdentity),
		BootSizeGiB: s.boot.SizeGiB, BootType: s.boot.Type, DataSizeGiB: s.data.SizeGiB, DataType: s.data.Type,
		DeviceName: s.volume.DeviceName, Stack: s.volume.Stack, MountPoint: s.volume.MountPoint, FilesystemUUID: s.volume.FilesystemUUID,
		OriginalVolumeSHA256: s.volumeHash, InstanceStatus: "RUNNING", DeletionProtection: true,
		EnrollmentSHA256:      backupHash(s.files["deployment-host-enrollment-"+op+".receipt.json"]),
		ServiceEvidenceSHA256: strings.Repeat("c", 64), ResourceObservationSHA256: strings.Repeat("d", 64),
		RecoveryOperationID: recoveryOp, RecoverySHA256: basis.recovery.digest,
		Cost: vmmaintenance.Cost{Currency: "USD", Month: month, Seconds: int64(month.AddDate(0, 1, 0).Sub(month) / time.Second),
			RunningMonthlyMicros: 1000000, RetainedMonthlyMicros: 500000, RunningForecastSHA256: strings.Repeat("a", 64),
			RetainedForecastSHA256: strings.Repeat("b", 64), ObservedAt: created.Add(-time.Minute), ValidUntil: until},
		DowntimeAcknowledged: true, PITREnabled: true, PITRGapAcknowledged: true,
		RecurringChargesAcknowledged: true, ManualRecoveryOnFailure: true, CreatedAt: created, ValidUntil: until,
	}
	if _, err := provision.ParseVMMaintenanceReview(growthSourceJSON(t, review)); err != nil {
		t.Fatal("fixture review", err)
	}
	return basis, review, now, key
}

func TestOriginalVMMaintenanceHistoryBindsCreationAndRehearsedRecovery(t *testing.T) {
	basis, review, now := originalMaintenanceFixture(t)
	raw := growthSourceJSON(t, review)
	history, err := readOriginalVMMaintenanceHistory(basis.source.directory, raw, now)
	if err != nil || !history.current(now) || history.current(review.ValidUntil) || history.digest != backupHash(raw) {
		t.Fatal("original maintenance history rejected or outlived approval", err)
	}
	for _, invalidTime := range []time.Time{time.Time{}, review.CreatedAt.Add(-time.Nanosecond), review.ValidUntil, now.In(time.FixedZone("zero-offset", 0)), now.In(time.FixedZone("other", 3600))} {
		if history.current(invalidTime) {
			t.Fatal("invalid time admitted current maintenance history", invalidTime)
		}
	}
	if history.basis.source.approval.ValidAt(now) || history.basis.recovery.records.approval.ValidAt(now) {
		t.Fatal("expired historical approval renewed")
	}
	// Enumerate the actual schema so a newly added field cannot silently escape
	// the retained review's typed equality check.
	for i := 0; i < reflect.TypeOf(history.review).NumField(); i++ {
		changed := *history
		field := reflect.ValueOf(&changed.review).Elem().Field(i)
		switch field.Kind() {
		case reflect.String:
			field.SetString(field.String() + "changed")
		case reflect.Bool:
			field.SetBool(!field.Bool())
		case reflect.Int64:
			field.SetInt(field.Int() + 1)
		case reflect.Slice:
			field.SetBytes(append(bytes.Clone(field.Bytes()), '\n'))
		case reflect.Struct:
			if field.Type() == reflect.TypeOf(time.Time{}) {
				field.Set(reflect.ValueOf(field.Interface().(time.Time).Add(time.Nanosecond)))
			} else {
				first := field.Field(0)
				if first.Kind() != reflect.String {
					t.Fatal("review schema needs a new tamper fixture")
				}
				first.SetString(first.String() + "changed")
			}
		default:
			t.Fatal("review schema needs a new tamper fixture")
		}
		if changed.current(now) {
			t.Fatal("changed review field retained authority", reflect.TypeOf(changed.review).Field(i).Name)
		}
	}
	unsealed := *history
	unsealed.validatedReview = [32]byte{}
	if unsealed.current(now) {
		t.Fatal("unvalidated history acquired authority")
	}
	changedMemory := *history
	changedMemory.review.Action = "invalid"
	changedMemory.digest = backupHash(growthSourceJSON(t, changedMemory.review))
	if changedMemory.current(now) {
		t.Fatal("recomputed digest bypassed validated history seal")
	}
	draft, ok := history.observationDraft(now)
	if !ok || !draft.current(now) || draft.digest == history.digest {
		t.Fatal("validated observation draft lost its own seal")
	}
	for _, field := range []func(*provision.VMMaintenanceReview) *time.Time{
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.ApplyApprovedAt },
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.Instance.CreatedAt },
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.BootDisk.CreatedAt },
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.DataDisk.CreatedAt },
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.Cost.Month },
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.Cost.ObservedAt },
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.Cost.ValidUntil },
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.CreatedAt },
		func(r *provision.VMMaintenanceReview) *time.Time { return &r.ValidUntil },
	} {
		changed := *history
		at := field(&changed.review)
		*at = at.In(time.FixedZone("zero-offset", 0))
		if !bytes.Equal(growthSourceJSON(t, changed.review), raw) {
			t.Fatal("timestamp fixture changed JSON")
		}
		if changed.current(now) {
			t.Fatal("equivalent JSON hid non-UTC review timestamp")
		}
	}
	changedPlan := *history
	changedPlan.review.ApplyPlan = append(bytes.Clone(changedPlan.review.ApplyPlan), '\n')
	if !bytes.Equal(growthSourceJSON(t, changedPlan.review), raw) {
		t.Fatal("plan whitespace fixture changed enclosing JSON")
	}
	if changedPlan.current(now) {
		t.Fatal("JSON normalization hid changed plan bytes")
	}
	if !history.current(now) {
		t.Fatal("review snapshot shared mutable plan bytes")
	}
	history.review.EnrollmentSHA256 = strings.Repeat("f", 64)
	if history.current(now) {
		t.Fatal("in-memory review replacement retained history binding")
	}
	history.review = review
	if !history.current(now) {
		t.Fatal("restored review rejected")
	}
	for name, mutate := range map[string]func(*provision.VMMaintenanceReview){
		"completion": func(r *provision.VMMaintenanceReview) { r.PreviousCompletionSHA256 = strings.Repeat("f", 64) },
		"enrollment": func(r *provision.VMMaintenanceReview) { r.EnrollmentSHA256 = strings.Repeat("f", 64) },
		"recovery":   func(r *provision.VMMaintenanceReview) { r.RecoverySHA256 = strings.Repeat("f", 64) },
		"volume":     func(r *provision.VMMaintenanceReview) { r.OriginalVolumeSHA256 = strings.Repeat("f", 64) },
		"instance":   func(r *provision.VMMaintenanceReview) { r.Instance.ID = "9001" },
		"boot":       func(r *provision.VMMaintenanceReview) { r.BootDisk.ID = "9002" },
		"data":       func(r *provision.VMMaintenanceReview) { r.DataDisk.ID = "9003" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := review
			mutate(&changed)
			if _, err := readOriginalVMMaintenanceHistory(basis.source.directory, growthSourceJSON(t, changed), now); err == nil {
				t.Fatal("foreign historical identity accepted")
			}
		})
	}
	changed := review
	changed.PreviousKind = "disk-growth"
	changed.PreviousOperationID = "op-8888888888888888"
	changed.PreviousGrowthOperationID = changed.PreviousOperationID
	changed.PreviousGrowthSHA256 = changed.PreviousCompletionSHA256
	changed.DataSizeGiB++
	if _, err := provision.ParseVMMaintenanceReview(growthSourceJSON(t, changed)); err != nil {
		t.Fatal("later growth fixture", err)
	}
	if _, err := readOriginalVMMaintenanceHistory(basis.source.directory, growthSourceJSON(t, changed), now); err == nil {
		t.Fatal("later growth misread as original deployment")
	}
	changed = review
	changed.Action, changed.InstanceStatus, changed.PreviousKind = "start", "TERMINATED", "vm-stop"
	changed.PreviousOperationID = "op-8888888888888888"
	if _, err := readOriginalVMMaintenanceHistory(basis.source.directory, growthSourceJSON(t, changed), now); err == nil {
		t.Fatal("start misread as running-host maintenance")
	}
	for _, name := range []string{
		"deployment-host-volume-" + review.ApplyOperationID + ".receipt.json",
		"deployment-operation-" + review.RecoveryOperationID + ".deployment-terminal-result.json",
	} {
		t.Run("tampered-"+name, func(t *testing.T) {
			path := filepath.Join(basis.source.directory.Path(), name)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			if history.current(now) {
				t.Fatal("tampered history remained current")
			}
			if _, err := readOriginalVMMaintenanceHistory(basis.source.directory, raw, now); err == nil {
				t.Fatal("tampered history reloaded")
			}
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
	if !history.current(now) || !bytes.Equal(raw, growthSourceJSON(t, review)) {
		t.Fatal("unchanged history lost after fixture restoration")
	}
}
