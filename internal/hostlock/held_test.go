// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostlock_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

func heldFixture(t *testing.T) (control.LockRecordV2, []byte, time.Time) {
	t.Helper()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	until := at.Add(time.Hour)
	lease := at.Add(5 * time.Minute)
	r, raw, err := control.SealLockRecordV2(control.LockRecordV2{
		Schema: control.LockRecordSchemaV2, Project: "example-project", Environment: "example-environment", State: control.LockStateHeld,
		WorkflowID: domain.DiskGrowthWorkflowID, OperationID: "op-1234567890abcdef", PlanID: "plan-1234567890abcdef", PlanV1Hash: strings.Repeat("a", 64), PlanDocumentSHA256: strings.Repeat("b", 64), ContractHash: strings.Repeat("c", 64), EnvelopeSHA256: strings.Repeat("d", 64), EnvelopeBindingSHA256: strings.Repeat("e", 64), AcquisitionID: strings.Repeat("1", 32),
		Holder:     &control.BootstrapHolderV1{Account: "operator@example.test", WorkstationID: "ws-" + strings.Repeat("2", 32), Hostname: "example-workstation", PID: 123, SessionID: strings.Repeat("3", 32)},
		AcquiredAt: &at, HeartbeatAt: &at, LeaseUntil: &lease, AuthorizationValidUntil: &until, ExcludesHostAutomations: true, Readers: []string{}, Client: &control.LockClientV1{Schema: control.LockClientSchemaV1, HeartbeatSequence: 1}, CLIVersion: "v0.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, raw, at
}
func parseHeld(t *testing.T, raw []byte, at time.Time) hostlock.Held {
	t.Helper()
	h, err := hostlock.ParseHeld(raw, "example-project", "example-environment", at)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func TestHeldHostReaderMatchesProductionWriterAndRenewal(t *testing.T) {
	r, raw, at := heldFixture(t)
	original := parseHeld(t, raw, at)
	sum := sha256.Sum256(raw)
	if original.SHA256() != hex.EncodeToString(sum[:]) || len(original.AcquisitionSHA256()) != 64 || original.OperationID() != r.OperationID || original.WorkflowID() != r.WorkflowID || original.ValidUntil() != *r.LeaseUntil {
		t.Fatal("incorrect binding")
	}
	if released, err := hostlock.ParseReleased(raw, r.Project, r.Environment); err == nil || released.SHA256() != "" {
		t.Fatal("held authorized automation")
	}
	renewed, err := control.RenewLockRecordV2(r, at.Add(time.Minute), "v0.0.1-test")
	if err != nil {
		t.Fatal(err)
	}
	_, nextRaw, err := control.SealLockRecordV2(renewed)
	if err != nil {
		t.Fatal(err)
	}
	next := parseHeld(t, nextRaw, at.Add(time.Minute))
	if !next.Continues(original, at.Add(2*time.Minute)) || next.AcquisitionSHA256() != original.AcquisitionSHA256() || original.Continues(next, at.Add(2*time.Minute)) {
		t.Fatal("renewal continuity")
	}
	if next.Continues(original, *r.LeaseUntil) {
		t.Fatal("expired prior observation revived")
	}
	if !original.Continues(original, at) || original.Fresh(at.Add(-time.Nanosecond)) || original.Fresh(*r.LeaseUntil) {
		t.Fatal("freshness boundary")
	}
	// A restart's resume: sealed while the prior lease was live, renewed after
	// that lease ended while the VM was down (owner decision 6 Dec 2026).
	// The controller renews on time throughout (a renewal after the lease
	// ended is refused by the writer), so chain two renewals.
	middle, err := control.RenewLockRecordV2(r, at.Add(4*time.Minute), "v0.0.1-test")
	if err != nil {
		t.Fatal(err)
	}
	late := at.Add(7 * time.Minute)
	resumed, err := control.RenewLockRecordV2(middle, late, "v0.0.1-test")
	if err != nil {
		t.Fatal(err)
	}
	_, resumedRaw, err := control.SealLockRecordV2(resumed)
	if err != nil {
		t.Fatal(err)
	}
	after := parseHeld(t, resumedRaw, late)
	sealed := at.Add(time.Minute)
	if after.Continues(original, late) || !after.ContinuesAcrossSeal(original, sealed, late) {
		t.Fatal("renewal across the stopped gap")
	}
	if after.ContinuesAcrossSeal(original, *r.LeaseUntil, late) || after.ContinuesAcrossSeal(original, at.Add(-time.Second), late) ||
		after.ContinuesAcrossSeal(original, late.Add(time.Second), late) || original.ContinuesAcrossSeal(after, sealed, late) ||
		after.ContinuesAcrossSeal(original, sealed, *resumed.LeaseUntil) {
		t.Fatal("resume continuity boundary")
	}
	raw[0] ^= 1
	if original.SHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("input alias")
	}
	for _, workflow := range []string{domain.ProvisioningWorkflowID, domain.RestoreWorkflowID, domain.TeardownWorkflowID, domain.VMMaintenanceWorkflowID} {
		r.WorkflowID = workflow
		_, data, err := control.SealLockRecordV2(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = parseHeld(t, data, at)
	}
}

// Malformed records are deliberately resealed without the production validator
// to prove semantic refusal independently of hash failure.
func unsafeHeldSeal(t *testing.T, r control.LockRecordV2) []byte {
	t.Helper()
	r.RecordSHA256 = ""
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	r.RecordSHA256 = hex.EncodeToString(sum[:])
	raw, err = json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestHeldHostReaderRejectsMalformedAndStaleRecords(t *testing.T) {
	mutations := map[string]func(*control.LockRecordV2){
		"unknown schema":    func(r *control.LockRecordV2) { r.Schema += "future" },
		"released":          func(r *control.LockRecordV2) { r.State = control.LockStateReleased },
		"unknown workflow":  func(r *control.LockRecordV2) { r.WorkflowID = "WF-UNKNOWN-01" },
		"wrong project":     func(r *control.LockRecordV2) { r.Project = "foreign-project" },
		"wrong environment": func(r *control.LockRecordV2) { r.Environment = "foreign-environment" },
		"operation":         func(r *control.LockRecordV2) { r.OperationID = "op-bad" },
		"plan":              func(r *control.LockRecordV2) { r.PlanID = "plan-bad" },
		"lineage":           func(r *control.LockRecordV2) { r.EnvelopeBindingSHA256 = "bad" },
		"acquisition":       func(r *control.LockRecordV2) { r.AcquisitionID = strings.Repeat("0", 32) },
		"no holder":         func(r *control.LockRecordV2) { r.Holder = nil },
		"principal":         func(r *control.LockRecordV2) { r.Holder.Account = "bad" },
		"principal control": func(r *control.LockRecordV2) { r.Holder.Account = "bad\x00@example.test" },
		"impersonation":     func(r *control.LockRecordV2) { r.Holder.Impersonated = "bad" },
		"workstation":       func(r *control.LockRecordV2) { r.Holder.WorkstationID = "bad" },
		"hostname":          func(r *control.LockRecordV2) { r.Holder.Hostname = "bad/host" },
		"PID":               func(r *control.LockRecordV2) { r.Holder.PID = 0 },
		"session":           func(r *control.LockRecordV2) { r.Holder.SessionID = strings.Repeat("0", 32) },
		"missing timestamp": func(r *control.LockRecordV2) { r.AcquiredAt = nil },
		"future heartbeat": func(r *control.LockRecordV2) {
			v := r.HeartbeatAt.Add(time.Second)
			r.HeartbeatAt = &v
			v2 := v.Add(5 * time.Minute)
			r.LeaseUntil = &v2
		},
		"acquired after heartbeat": func(r *control.LockRecordV2) { v := r.HeartbeatAt.Add(time.Second); r.AcquiredAt = &v },
		"wrong lease":              func(r *control.LockRecordV2) { v := r.LeaseUntil.Add(time.Second); r.LeaseUntil = &v },
		"expired approval":         func(r *control.LockRecordV2) { r.AuthorizationValidUntil = r.HeartbeatAt },
		"no exclusion":             func(r *control.LockRecordV2) { r.ExcludesHostAutomations = false },
		"null readers":             func(r *control.LockRecordV2) { r.Readers = nil },
		"reader":                   func(r *control.LockRecordV2) { r.Readers = []string{"foreign"} },
		"missing client":           func(r *control.LockRecordV2) { r.Client = nil },
		"client schema":            func(r *control.LockRecordV2) { r.Client.Schema = "future" },
		"zero sequence":            func(r *control.LockRecordV2) { r.Client.HeartbeatSequence = 0 },
		"no version":               func(r *control.LockRecordV2) { r.CLIVersion = "" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			r, _, at := heldFixture(t)
			mutate(&r)
			if got, err := hostlock.ParseHeld(unsafeHeldSeal(t, r), "example-project", "example-environment", at); err == nil || got.SHA256() != "" {
				t.Fatal("invalid sealed record accepted")
			}
		})
	}
	_, raw, at := heldFixture(t)
	for _, bad := range [][]byte{nil, bytes.Repeat([]byte("x"), 65537), append(bytes.Clone(raw), '\n'), append(bytes.Clone(raw), []byte("{}")...), append([]byte(`{"extra":false,`), raw[1:]...), append([]byte(`{"state":"held",`), raw[1:]...), bytes.Replace(raw, []byte(`"recordSha256":"`), []byte(`"recordSha256":"0`), 1)} {
		if got, err := hostlock.ParseHeld(bad, "example-project", "example-environment", at); err == nil || got.SHA256() != "" {
			t.Fatal("ambiguous record accepted")
		}
	}
	for _, now := range []time.Time{time.Time{}, at.Add(-time.Nanosecond), at.Add(5 * time.Minute)} {
		if _, err := hostlock.ParseHeld(raw, "example-project", "example-environment", now); err == nil {
			t.Fatal("stale or future record accepted")
		}
	}
}

func TestHeldContinuityRejectsChangedAcquisitionAndUnsequencedUpdates(t *testing.T) {
	for _, mutate := range []func(*control.LockRecordV2){
		func(r *control.LockRecordV2) { r.AcquisitionID = strings.Repeat("4", 32) },
		func(r *control.LockRecordV2) { r.Holder.SessionID = strings.Repeat("5", 32) },
		func(r *control.LockRecordV2) { r.OperationID = "op-0000000000000001" },
		func(r *control.LockRecordV2) { r.EnvelopeSHA256 = strings.Repeat("f", 64) },
		func(r *control.LockRecordV2) { r.Client.HeartbeatSequence++ },
		func(r *control.LockRecordV2) { r.CLIVersion = "changed-without-heartbeat" },
	} {
		r, raw, at := heldFixture(t)
		original := parseHeld(t, raw, at)
		mutate(&r)
		changed := parseHeld(t, unsafeHeldSeal(t, r), at)
		if changed.Continues(original, at) {
			t.Fatal("changed acquisition or unsequenced heartbeat accepted")
		}
	}
	r, _, at := heldFixture(t)
	until := at.Add(time.Second)
	r.AuthorizationValidUntil = &until
	h := parseHeld(t, unsafeHeldSeal(t, r), at)
	if h.ValidUntil() != until || h.Fresh(until) {
		t.Fatal("approval expiry ignored")
	}
	if (hostlock.Held{}).Fresh(at) || h.Continues(hostlock.Held{}, at) || (hostlock.Held{}).Continues(h, at) || !(hostlock.Held{}).ValidUntil().IsZero() {
		t.Fatal("zero observation usable")
	}
}
