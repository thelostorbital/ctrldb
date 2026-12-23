// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func vmMaintenanceReviewFixture(t *testing.T) VMMaintenanceReview {
	t.Helper()
	g := diskGrowthReviewFixture(t)
	p, err := Parse(g.ApplyPlan)
	if err != nil {
		t.Fatal(err)
	}
	c, err := sourceConfiguration(p)
	if err != nil {
		t.Fatal(err)
	}
	return VMMaintenanceReview{
		Schema: "VMMaintenanceReviewV1", Action: "stop", Account: g.Account, Project: g.Project, ProjectNumber: g.ProjectNumber, Environment: g.Environment, OperationID: g.OperationID,
		ApplyOperationID: g.ApplyOperationID, ApplyApprovalSHA256: g.ApplyApprovalSHA256, ApplyApprovedAt: g.ApplyApprovedAt, ApplyPlan: g.ApplyPlan,
		PreviousOperationID: g.ApplyOperationID, PreviousKind: "provision", PreviousCompletionSHA256: strings.Repeat("a", 64), Zone: g.Zone, MachineType: c.MachineType(), Instance: g.Instance, BootDisk: g.BootDisk, DataDisk: g.DataDisk,
		BootSizeGiB: g.BootSizeGiB, BootType: g.BootType, DataSizeGiB: g.OldSizeGiB, DataType: g.DataType, DeviceName: g.DeviceName, Stack: g.Stack, MountPoint: g.MountPoint, FilesystemUUID: g.FilesystemUUID, OriginalVolumeSHA256: g.OriginalVolumeSHA256,
		InstanceStatus: "RUNNING", DeletionProtection: true, EnrollmentSHA256: strings.Repeat("b", 64), ServiceEvidenceSHA256: strings.Repeat("c", 64), ResourceObservationSHA256: strings.Repeat("d", 64), RecoveryOperationID: g.RecoveryOperationID, RecoverySHA256: g.RecoverySHA256,
		Cost:                 VMMaintenanceCost{Currency: "USD", Month: g.Cost.Month, Seconds: g.Cost.Seconds, RunningMonthlyMicros: 1000000, RetainedMonthlyMicros: 500000, RunningForecastSHA256: g.Cost.CurrentForecastSHA256, RetainedForecastSHA256: g.Cost.IncrementForecastSHA256, ObservedAt: g.CreatedAt, ValidUntil: g.ValidUntil},
		DowntimeAcknowledged: true, PITREnabled: true, PITRGapAcknowledged: true, RecurringChargesAcknowledged: true, ManualRecoveryOnFailure: true, CreatedAt: g.CreatedAt, ValidUntil: g.ValidUntil,
	}
}
func vmReviewBytes(t *testing.T, r VMMaintenanceReview) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVMMaintenanceReviewBindsActionAndOperationLineage(t *testing.T) {
	for _, action := range []string{"stop", "start", "restart"} {
		r := vmMaintenanceReviewFixture(t)
		r.Action = action
		if action == "start" {
			r.InstanceStatus = "TERMINATED"
			r.PreviousKind = "vm-stop"
			r.PreviousOperationID = "op-0000000000000004"
		}
		got, err := ParseVMMaintenanceReview(vmReviewBytes(t, r))
		if err != nil {
			t.Fatal(action, err)
		}
		if !got.ValidAt(r.CreatedAt) || got.ValidAt(r.ValidUntil) || got.ValidAt(r.CreatedAt.Add(-time.Nanosecond)) {
			t.Fatal("validity")
		}
		steps := got.Steps()
		preparationCertificate := slices.Index(steps, "authorize-preparation-admin-certificate")
		recoveryCertificate := slices.Index(steps, "authorize-recovery-admin-certificate")
		if (preparationCertificate >= 0) != (action != "start") || (recoveryCertificate >= 0) != (action != "stop") {
			t.Fatal("certificate consent does not match the action")
		}
		if action != "start" && preparationCertificate >= slices.Index(steps, "exclude-host-automation") {
			t.Fatal("preparation access missing before host effects")
		}
		if action != "stop" && (recoveryCertificate <= slices.Index(steps, "start-original-vm") || recoveryCertificate >= slices.Index(steps, "verify-original-host-and-disks")) {
			t.Fatal("recovery access is not bound to the started host")
		}
		stop := slices.Index(steps, "stop-original-vm")
		start := slices.Index(steps, "start-original-vm")
		if steps[len(steps)-1] != "record-completion-and-release" || slices.Index(steps[:len(steps)-1], "record-completion-and-release") >= 0 {
			t.Fatal("premature release")
		}
		if action == "stop" && (stop < 0 || start >= 0) || action == "start" && (start < 0 || stop >= 0) || action == "restart" && (stop < 0 || start <= stop) {
			t.Fatal("wrong sequence")
		}
		if action != "start" && (slices.Index(steps, "verify-protected-drain-bytes") >= slices.Index(steps, "stop-original-pbm") || slices.Index(steps, "stop-original-pbm") >= slices.Index(steps, "stop-original-mongodb")) {
			t.Fatal("unsafe shutdown order")
		}
		if action != "stop" && slices.Index(steps, "verify-tls-and-primary") >= slices.Index(steps, "resume-original-pbm") {
			t.Fatal("unsafe startup order")
		}
	}
	r := vmMaintenanceReviewFixture(t)
	r.DataSizeGiB = 150
	r.PreviousKind = "disk-growth"
	r.PreviousOperationID = "op-0000000000000004"
	r.PreviousGrowthOperationID = r.PreviousOperationID
	r.PreviousGrowthSHA256 = r.PreviousCompletionSHA256
	if _, err := ParseVMMaintenanceReview(vmReviewBytes(t, r)); err != nil {
		t.Fatal("grown deployment", err)
	}
	r.PreviousKind = "vm-restart"
	r.PreviousOperationID = "op-0000000000000005"
	if _, err := ParseVMMaintenanceReview(vmReviewBytes(t, r)); err != nil {
		t.Fatal("maintenance after growth", err)
	}
	// Stopping can reduce a pre-existing over-ceiling bill; resuming cannot
	// silently reinstate that bill without a separately changed cost policy.
	r = vmMaintenanceReviewFixture(t)
	r.Cost.RunningMonthlyMicros = math.MaxInt64
	if _, err := ParseVMMaintenanceReview(vmReviewBytes(t, r)); err != nil {
		t.Fatal("cost-reducing stop refused", err)
	}
	r.Action = "restart"
	if _, err := ParseVMMaintenanceReview(vmReviewBytes(t, r)); err == nil {
		t.Fatal("over-ceiling restart accepted")
	}
}

func TestVMMaintenanceReviewRefusesUnsafeScopeAndConsent(t *testing.T) {
	for name, mutate := range map[string]func(*VMMaintenanceReview){
		"action":               func(r *VMMaintenanceReview) { r.Action = "reset" },
		"running start":        func(r *VMMaintenanceReview) { r.Action = "start" },
		"stopped stop":         func(r *VMMaintenanceReview) { r.InstanceStatus = "TERMINATED" },
		"suspended":            func(r *VMMaintenanceReview) { r.InstanceStatus = "SUSPENDED" },
		"no previous stop":     func(r *VMMaintenanceReview) { r.Action = "start"; r.InstanceStatus = "TERMINATED" },
		"wrong original chain": func(r *VMMaintenanceReview) { r.PreviousOperationID = "op-0000000000000004" },
		"self previous":        func(r *VMMaintenanceReview) { r.PreviousOperationID = r.OperationID },
		"unknown previous":     func(r *VMMaintenanceReview) { r.PreviousKind = "foreign" },
		"self recovery":        func(r *VMMaintenanceReview) { r.RecoveryOperationID = r.OperationID },
		"no recovery":          func(r *VMMaintenanceReview) { r.RecoverySHA256 = "" },
		"no enrollment":        func(r *VMMaintenanceReview) { r.EnrollmentSHA256 = "" },
		"no service custody":   func(r *VMMaintenanceReview) { r.ServiceEvidenceSHA256 = "" },
		"wrong account":        func(r *VMMaintenanceReview) { r.Account = "foreign@example.test" },
		"wrong machine":        func(r *VMMaintenanceReview) { r.MachineType = "foreign" },
		"wrong zone":           func(r *VMMaintenanceReview) { r.Zone = "us-central1-b" },
		"wrong disk":           func(r *VMMaintenanceReview) { r.DataDisk.Name = "foreign" },
		"same disk":            func(r *VMMaintenanceReview) { r.DataDisk.ID = r.BootDisk.ID },
		"numeric alias":        func(r *VMMaintenanceReview) { r.Instance.ID = "01001" },
		"numeric overflow":     func(r *VMMaintenanceReview) { r.Instance.ID = "18446744073709551616" },
		"preexisting":          func(r *VMMaintenanceReview) { r.Instance.CreatedAt = r.ApplyApprovedAt.Add(-time.Second) },
		"future":               func(r *VMMaintenanceReview) { r.Instance.CreatedAt = r.CreatedAt.Add(time.Second) },
		"boot deletion":        func(r *VMMaintenanceReview) { r.BootDiskAutoDelete = true },
		"data deletion":        func(r *VMMaintenanceReview) { r.DataDiskAutoDelete = true },
		"unprotected":          func(r *VMMaintenanceReview) { r.DeletionProtection = false },
		"wrong boot size":      func(r *VMMaintenanceReview) { r.BootSizeGiB++ },
		"wrong data type":      func(r *VMMaintenanceReview) { r.DataType = "pd-ssd" },
		"shrunken":             func(r *VMMaintenanceReview) { r.DataSizeGiB = 1 },
		"missing growth":       func(r *VMMaintenanceReview) { r.DataSizeGiB++ },
		"unneeded growth":      func(r *VMMaintenanceReview) { r.PreviousGrowthOperationID = "op-0000000000000004" },
		"wrong mount":          func(r *VMMaintenanceReview) { r.MountPoint = "/foreign" },
		"no UUID":              func(r *VMMaintenanceReview) { r.FilesystemUUID = "" },
		"downtime":             func(r *VMMaintenanceReview) { r.DowntimeAcknowledged = false },
		"PITR gap":             func(r *VMMaintenanceReview) { r.PITRGapAcknowledged = false },
		"charges":              func(r *VMMaintenanceReview) { r.RecurringChargesAcknowledged = false },
		"failure":              func(r *VMMaintenanceReview) { r.ManualRecoveryOnFailure = false },
		"extended approval": func(r *VMMaintenanceReview) {
			r.ValidUntil = r.CreatedAt.Add(VMMaintenanceReviewValidity + time.Minute)
		},
		"currency":            func(r *VMMaintenanceReview) { r.Cost.Currency = "EUR" },
		"negative price":      func(r *VMMaintenanceReview) { r.Cost.RetainedMonthlyMicros = -1 },
		"wrong retained bill": func(r *VMMaintenanceReview) { r.Cost.RetainedMonthlyMicros = r.Cost.RunningMonthlyMicros + 1 },
		"month":               func(r *VMMaintenanceReview) { r.Cost.Seconds++ },
		// Consent may outlast the quote (owner decision, 5 Dec 2026), but the
		// quote must still be valid when the review is created.
		"expired quote": func(r *VMMaintenanceReview) { r.Cost.ValidUntil = r.CreatedAt },
		"stale quote": func(r *VMMaintenanceReview) {
			r.Cost.ObservedAt = r.CreatedAt.Add(-observation.MaxEvidenceLifetime - time.Minute)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := vmMaintenanceReviewFixture(t)
			mutate(&r)
			if _, err := ParseVMMaintenanceReview(vmReviewBytes(t, r)); err == nil {
				t.Fatal("unsafe proposal accepted")
			}
			if _, err := r.SHA256(); err == nil || r.ValidAt(r.CreatedAt) || r.Steps() != nil {
				t.Fatal("invalid review usable")
			}
		})
	}
	raw := vmReviewBytes(t, vmMaintenanceReviewFixture(t))
	for _, bad := range [][]byte{append(bytes.Clone(raw), '\n'), append(bytes.Clone(raw), []byte("{}")...), append([]byte(`{"unknown":null,`), raw[1:]...), append([]byte(`{"action":"stop",`), raw[1:]...), bytes.Replace(raw, []byte(`"action"`), []byte(`"Action"`), 1)} {
		if _, err := ParseVMMaintenanceReview(bad); err == nil {
			t.Fatal("noncanonical review accepted")
		}
	}
}

func TestWriteVMMaintenanceReviewFixture(t *testing.T) {
	raw := vmReviewBytes(t, vmMaintenanceReviewFixture(t))
	path := "../control/testdata/vm-maintenance-review.json"
	if os.Getenv("CTRLDB_WRITE_FIXTURES") == "1" {
		if err := os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(committed, raw) {
		t.Fatal("VM review fixture stale; regenerate with CTRLDB_WRITE_FIXTURES=1", err)
	}
}

func TestVMMaintenanceReviewPreservesDisabledPITR(t *testing.T) {
	r := vmMaintenanceReviewFixture(t)
	request, _ := requestFixtureWith(t, func(text string) string {
		return strings.Replace(text, "pitr:\n      enabled: true", "pitr:\n      enabled: false", 1)
	})
	p, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	r.ApplyPlan = p.JSON()
	r.PITREnabled, r.PITRGapAcknowledged = false, false
	r.Action = "restart"
	if _, err := ParseVMMaintenanceReview(vmReviewBytes(t, r)); err != nil {
		t.Fatal(err)
	}
	steps := r.Steps()
	if slices.Contains(steps, "pause-and-drain-pitr") || slices.Contains(steps, "restore-pitr-and-verify-protection") || !slices.Contains(steps, "verify-protected-base-backup") || !slices.Contains(steps, "verify-base-backup-protection") {
		t.Fatal("disabled PITR changed by review")
	}
	r.PITREnabled = true
	if _, err := ParseVMMaintenanceReview(vmReviewBytes(t, r)); err == nil {
		t.Fatal("PITR configuration drift accepted")
	}
}

func TestVMMaintenanceRestartRequiresSupportedPITRSpan(t *testing.T) {
	for span, want := range map[string]bool{"20": true, "21": false} {
		request, _ := requestFixtureWith(t, func(text string) string {
			return strings.Replace(text, "oplogSpanMin: 15", "oplogSpanMin: "+span, 1)
		})
		plan, err := Compile(request)
		if err != nil {
			t.Fatal(err)
		}
		for _, action := range []string{"stop", "restart"} {
			r := vmMaintenanceReviewFixture(t)
			r.Action, r.ApplyPlan = action, plan.JSON()
			// Stopping waits for no chunk, so any span may be stopped.
			if _, err := ParseVMMaintenanceReview(vmReviewBytes(t, r)); (err == nil) != (want || action == "stop") {
				t.Fatal("wrong decision", action, span, err)
			}
		}
	}
}
