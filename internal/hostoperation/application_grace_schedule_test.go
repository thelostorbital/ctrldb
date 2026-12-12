// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// This synthetic signed bundle tests historical interpretation, not current
// native custody, actual scheduling, or permission to run a worker.
func graceScheduleFixture(t *testing.T) (*os.Root, string, applicationGraceScheduleRecord, applicationAccessHistory, host.PBMStorageConfiguration, time.Time) {
	t.Helper()
	old, recovery, storage, history, evidence, report, now := rotationRetirementEvidenceFixture(t)
	value := old.request
	value.Review.Lifecycle.RetirementMode = "after-grace"
	value.Review.Lifecycle.GraceHours = 24
	value = rotationRequestFixture(t, value.Review)
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, value), now)
	if err != nil {
		t.Fatal(err)
	}
	recovery.RequestSHA256 = request.SHA256()
	report.Second.RequestSHA256 = request.SHA256()
	report.Second.Users.Pairs = append(report.Second.Users.Pairs, request.request.Review.Observation.Pairs...)
	for i := range report.Second.Users.Pairs {
		report.Second.Users.Pairs[i].A.State = "active"
		report.Second.Users.Pairs[i].B.State = "active"
	}
	evidence.RequestSHA256 = request.SHA256()
	evidence.RecoverySHA256 = recovery.SHA256()
	evidence.HandoverSHA256 = report.SHA256()
	grant, err := DraftApplicationGraceDelegation(request, report, evidence, now)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := rotationRetirementTargets(history, request, report)
	if err != nil {
		t.Fatal(err)
	}
	desired.OldBefore.ObservedAt = now
	desired.NewBefore.ObservedAt = now
	raw, err := json.Marshal(desired)
	if err != nil {
		t.Fatal(err)
	}
	original := request.request.Review.Observation.Pairs[0].ConnectionsA
	c := hostmongo.ApplicationConnections{ReplicaSet: original.ReplicaSet, Node: original.Node, User: desired.Old.Name, AuthDB: "admin", StartedAt: now, ObservedAt: now}
	intent := hostmongo.ApplicationRotationRetirementIntent{OperationID: desired.OperationID, ConfigurationSHA256: maintenanceDigest(raw), ReplicaSet: c.ReplicaSet, MemberDNS: c.Node, Mode: "after-grace", LockAfter: now.Truncate(time.Millisecond).Add(24 * time.Hour), Old: desired.OldBefore, New: desired.NewBefore, OldConnections: c, NewConnections: c, StartedAt: now, AdministrativeBoundary: hostmongo.ApplicationAdministrativeBoundary{Schema: "HostApplicationAdministrativeBoundaryV1", OperationID: grant.ProvisioningOperationID, ReplicaSet: c.ReplicaSet, Node: c.Node, InventorySHA256: strings.Repeat("a", 64), ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}}
	intent.NewConnections.User = desired.New.Name
	intent.NewConnections.Active = 1
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	if writeEnrollmentFile(root, "controller-session.pub", public) != nil {
		t.Fatal("key")
	}
	requestRaw := rotationRequestBytes(t, value)
	requestEnvelope, err := json.Marshal(ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", requestRaw, ed25519.Sign(key, ApplicationRotationSigningBytes(requestRaw))})
	if err != nil {
		t.Fatal(err)
	}
	evidenceRaw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	evidenceEnvelope, err := json.Marshal(ApplicationRotationRetirementEvidenceEnvelope{"HostApplicationRotationRetirementEvidenceEnvelopeV1", evidenceRaw, ed25519.Sign(key, ApplicationRotationRetirementEvidenceSigningBytes(evidenceRaw))})
	if err != nil {
		t.Fatal(err)
	}
	grantRaw, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	grantEnvelope, err := json.Marshal(ApplicationGraceDelegationEnvelope{"HostApplicationGraceDelegationEnvelopeV1", grantRaw, ed25519.Sign(key, ApplicationGraceDelegationSigningBytes(grantRaw))})
	if err != nil {
		t.Fatal(err)
	}
	r := rotationRetirementIntentRecord{Schema: "HostApplicationRotationRetirementIntentV1", OwnerGeneration: "1", OwnerSHA256: strings.Repeat("f", 64), RequestEnvelope: requestEnvelope, EvidenceEnvelope: evidenceEnvelope, AuthorizationSHA256: grant.AuthorizationSHA256, Recovery: recovery, Handover: report, Desired: desired, Intent: intent, RecordedAt: now}
	return root, maintenanceDigest(public), applicationGraceScheduleRecord{"HostApplicationGraceScheduleV1", r, grantEnvelope}, history, storage, now
}
func TestApplicationGraceScheduleAuthenticatesHistoryWithoutExtendingConsent(t *testing.T) {
	root, pin, record, history, storage, at := graceScheduleFixture(t)
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	later := at.Add(24*time.Hour + time.Second)
	got, err := verifyApplicationGraceSchedule(root, pin, raw, record.Retirement.AuthorizationSHA256, history, storage, later)
	if err != nil {
		t.Fatal(err)
	}
	if got.request.fresh(later) {
		t.Fatal("historical consent became fresh")
	}
	if _, err := VerifyApplicationRotationEnvelope(root, pin, record.Retirement.RequestEnvelope, later); err == nil {
		t.Fatal("expired interactive request admitted")
	}
	if got.scope.SchedulingIntentSHA256 != maintenanceDigest(raw) || got.scope.UserID != record.Retirement.Intent.Old.UserID || got.scope.AuthorizationSHA256 != record.Retirement.AuthorizationSHA256 || got.intent != record.Retirement.Intent || got.digest != maintenanceDigest(raw) {
		t.Fatal("wrong historical binding")
	}
	// A valid history supplies no successful scheduling result or mutation handle.
	if got.desired.Mode != "after-grace" || got.desired.GraceHours != 24 {
		t.Fatal("wrong policy")
	}
}
func TestApplicationGraceScheduleRejectsAlteredScopeAndTiming(t *testing.T) {
	faults := []string{"schema", "authorization", "pin", "missing-grant", "request-signature", "evidence-signature", "grant-signature", "record-future", "record-expired", "intent-before-grant", "intent-future", "deadline", "millisecond", "mode", "hours", "old-uuid", "new-uuid", "old-user", "old-role", "inventory", "idle-exception", "config", "operation", "node", "owner", "owner-generation", "handover", "recovery", "boundary-owner", "boundary-expired", "boundary-hash", "old-active", "old-idle", "new-idle", "negative", "overflow", "sample-before-grant", "sample-after-intent", "user-time-zone", "foreign-history", "foreign-storage", "unknown", "duplicate", "trailing"}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			root, pin, r, h, storage, at := graceScheduleFixture(t)
			authorization := r.Retirement.AuthorizationSHA256
			i := &r.Retirement.Intent
			switch fault {
			case "schema":
				r.Schema = "future"
			case "authorization":
				authorization = strings.Repeat("e", 64)
			case "pin":
				pin = strings.Repeat("e", 64)
			case "missing-grant":
				r.DelegationEnvelope = nil
			case "request-signature":
				var e ApplicationRotationEnvelope
				_ = json.Unmarshal(r.Retirement.RequestEnvelope, &e)
				e.Signature[0] ^= 1
				r.Retirement.RequestEnvelope, _ = json.Marshal(e)
			case "evidence-signature":
				var e ApplicationRotationRetirementEvidenceEnvelope
				_ = json.Unmarshal(r.Retirement.EvidenceEnvelope, &e)
				e.Signature[0] ^= 1
				r.Retirement.EvidenceEnvelope, _ = json.Marshal(e)
			case "grant-signature":
				var e ApplicationGraceDelegationEnvelope
				_ = json.Unmarshal(r.DelegationEnvelope, &e)
				e.Signature[0] ^= 1
				r.DelegationEnvelope, _ = json.Marshal(e)
			case "record-future":
				r.Retirement.RecordedAt = at.Add(25 * time.Hour)
			case "record-expired":
				r.Retirement.RecordedAt = at.Add(time.Hour)
			case "intent-before-grant":
				i.StartedAt = at.Add(-time.Nanosecond)
			case "intent-future":
				i.StartedAt = at.Add(time.Nanosecond)
			case "deadline":
				i.LockAfter = i.LockAfter.Add(time.Hour)
			case "millisecond":
				i.LockAfter = i.LockAfter.Add(time.Nanosecond)
			case "mode":
				i.Mode = "lock-now"
			case "hours":
				r.Retirement.Desired.GraceHours = 1
			case "old-uuid":
				i.Old.UserID = strings.Repeat("e", 32)
			case "new-uuid":
				i.New.UserID = strings.Repeat("e", 32)
			case "old-user":
				r.Retirement.Desired.Old.Name = "foreign"
			case "old-role":
				r.Retirement.Desired.Old.Role = "read"
			case "inventory":
				r.Retirement.Desired.Users = nil
			case "idle-exception":
				r.Retirement.Desired.AllowIdle = true
			case "config":
				i.ConfigurationSHA256 = strings.Repeat("e", 64)
			case "operation":
				i.OperationID = "op-ffffffffffffffff"
			case "node":
				i.MemberDNS = "foreign.internal"
			case "owner":
				r.Retirement.OwnerSHA256 = strings.Repeat("0", 64)
			case "owner-generation":
				r.Retirement.OwnerGeneration = "01"
			case "handover":
				r.Retirement.Handover.Converged = false
			case "recovery":
				r.Retirement.Recovery.AuthorizationSHA256 = strings.Repeat("e", 64)
			case "boundary-owner":
				i.AdministrativeBoundary.OperationID = "foreign"
			case "boundary-expired":
				i.AdministrativeBoundary.ValidUntil = at
			case "boundary-hash":
				i.AdministrativeBoundary.InventorySHA256 = strings.Repeat("0", 64)
			case "old-active":
				i.OldConnections.Active = 1
			case "old-idle":
				i.OldConnections.Idle = 1
			case "new-idle":
				i.NewConnections.Active = 0
			case "negative":
				i.NewConnections.Active = -1
			case "overflow":
				i.NewConnections.Active = int(^uint(0) >> 1)
				i.NewConnections.Idle = i.NewConnections.Active
			case "sample-before-grant":
				i.OldConnections.StartedAt = at.Add(-time.Nanosecond)
			case "sample-after-intent":
				i.OldConnections.ObservedAt = at.Add(time.Nanosecond)
			case "user-time-zone":
				i.Old.ObservedAt = i.Old.ObservedAt.In(time.FixedZone("offset", 3600))
			case "foreign-history":
				h.digest = strings.Repeat("e", 64)
			case "foreign-storage":
				storage = host.PBMStorageConfiguration{}
			}
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "unknown":
				raw = append(raw[:len(raw)-1], []byte(`,"foreign":true}`)...)
			case "duplicate":
				raw = append(raw[:len(raw)-1], []byte(`,"schema":"HostApplicationGraceScheduleV1"}`)...)
			case "trailing":
				raw = append(raw, '\n')
			}
			got, err := verifyApplicationGraceSchedule(root, pin, raw, authorization, h, storage, at.Add(24*time.Hour))
			if err == nil || got.digest != "" || got.scope.User != "" {
				t.Fatal("invalid schedule accepted", fault)
			}
		})
	}
}

func TestApplicationGraceScheduledHistoryRequiresCompletePinnedReceipts(t *testing.T) {
	for _, fault := range []string{"none", "intent-only", "changed-result", "locked", "same-document", "new-changed", "result-expired", "result-after-evidence", "old-before-record", "wrong-intent", "unknown", "replaced", "deleted"} {
		t.Run(fault, func(t *testing.T) {
			root, pin, record, history, storage, at := graceScheduleFixture(t)
			if fault == "old-before-record" {
				record.Retirement.RecordedAt = at.Add(time.Millisecond)
			}
			raw, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			if writeEnrollmentFile(root, graceScheduleNames[0], raw) != nil {
				t.Fatal("intent")
			}
			i := record.Retirement.Intent
			result := applicationGraceScheduledRecord{Schema: "HostApplicationGraceScheduledV2", IntentSHA256: maintenanceDigest(raw), Scheduled: hostmongo.ApplicationRotationRetired{Intent: i, Old: i.Old, New: i.New, PostWrite: rotationPostWriteFixture(i, at)}, RecordedAt: at}
			result.Scheduled.Old.DocumentSHA256 = strings.Repeat("5", 64)
			switch fault {
			case "locked":
				result.Scheduled.Old.State = "authorizationLocked"
			case "same-document":
				result.Scheduled.Old.DocumentSHA256 = i.Old.DocumentSHA256
			case "new-changed":
				result.Scheduled.New.DocumentSHA256 = strings.Repeat("5", 64)
			case "result-expired":
				result.RecordedAt = at.Add(time.Hour)
			case "old-before-record":
				result.RecordedAt = record.Retirement.RecordedAt
			case "result-after-evidence":
				result.RecordedAt = at.Add(30 * time.Second)
			case "wrong-intent":
				result.IntentSHA256 = strings.Repeat("e", 64)
			}
			resultRaw, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			if fault != "intent-only" && writeEnrollmentFile(root, graceScheduleNames[1], resultRaw) != nil {
				t.Fatal("result")
			}
			if fault == "unknown" && root.WriteFile("application-grace.schedule-foreign.json", []byte(`{}`), 0600) != nil {
				t.Fatal("foreign")
			}
			h, err := loadApplicationGraceScheduledHistory(root, pin, record.Retirement.AuthorizationSHA256, history, storage, at.Add(24*time.Hour))
			valid := fault == "none" || fault == "changed-result" || fault == "replaced" || fault == "deleted"
			if (err == nil) != valid {
				t.Fatal("receipt validation", fault, err)
			}
			if !valid {
				if h != nil {
					t.Fatal("partial result escaped")
				}
				return
			}
			switch fault {
			case "changed-result":
				err = root.WriteFile(graceScheduleNames[1], []byte(`{}`), 0600)
			case "replaced":
				err = root.Rename(graceScheduleNames[1], "saved")
				if err == nil {
					err = root.WriteFile(graceScheduleNames[1], resultRaw, 0600)
				}
			case "deleted":
				err = root.Remove(graceScheduleNames[0])
			}
			if err != nil {
				t.Fatal(err)
			}
			if (h.check(root) == nil) != (fault == "none") {
				t.Fatal("receipt drift accepted", fault)
			}
		})
	}
}
