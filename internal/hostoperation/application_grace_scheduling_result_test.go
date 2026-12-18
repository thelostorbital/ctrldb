// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestApplicationGraceSchedulingResultMatchesOriginal(t *testing.T) {
	root, pin, record, history, _, at := graceScheduleFixture(t)
	request, err := VerifyApplicationRotationEnvelope(root, pin, record.Retirement.RequestEnvelope, at)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := verifyApplicationGraceDelegation(root, pin, record.DelegationEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	clone := func(raw []byte, value any) {
		t.Helper()
		if json.Unmarshal(raw, value) != nil {
			t.Fatal("clone fixture")
		}
	}
	i := record.Retirement.Intent
	result := ApplicationGraceSchedulingResult{
		Schema: "HostApplicationGraceSchedulingResultV2", RequestSHA256: request.SHA256(),
		DelegationSHA256: grant.digest, Desired: record.Retirement.Desired,
		Scheduled:    hostmongo.ApplicationRotationRetired{Intent: i, Old: i.Old, New: i.New, PostWrite: rotationPostWriteFixture(i, at)},
		IntentSHA256: maintenanceDigest(marshal(record)), IntentRecordedAt: at, RecordedAt: at,
	}
	result.Scheduled.Old.DocumentSHA256 = strings.Repeat("5", 64)
	result.ResultSHA256 = maintenanceDigest(marshal(applicationGraceScheduledRecord{"HostApplicationGraceScheduledV2", result.IntentSHA256, result.Scheduled, at}))
	resultRaw, originalRaw, handoverRaw := marshal(result), marshal(history.receipt), marshal(record.Retirement.Handover)
	for _, fault := range []string{"none", "old-schema", "post-missing", "post-old-active", "post-new-unused", "post-clock-missing", "post-clock-stale", "post-primary-foreign", "post-after-record", "schema", "request", "delegation-digest", "intent-digest", "result-digest", "original-receipt", "handover", "grant-approval", "grant-authorization", "grant-profile", "grant-policy", "grant-expiry", "grant-scope", "configuration", "role", "database", "idle-exception", "mode", "old-uuid", "new-uuid", "old-owner", "new-owner", "intent-config", "node", "deadline", "old-active", "old-idle", "new-unused", "old-count-negative", "new-count-overflow", "before-command", "boundary-before-command", "sample-before-command", "desired-before-command", "intent-record-before-intent", "future-record", "future-completion", "completion-before-command", "expired", "old-locked", "old-unchanged", "new-changed", "post-before-intent", "timezone", "missing-start"} {
		t.Run(fault, func(t *testing.T) {
			var r ApplicationGraceSchedulingResult
			var original AccessReceipt
			var report ApplicationRotationHandoverObservation
			clone(resultRaw, &r)
			clone(originalRaw, &original)
			clone(handoverRaw, &report)
			g := grant.value
			started, completed, now := at, at, at
			i := &r.Scheduled.Intent
			switch fault {
			case "old-schema":
				r.Schema = "HostApplicationGraceSchedulingResultV1"
			case "post-missing":
				r.Scheduled.PostWrite = hostmongo.ApplicationRotationPostWrite{}
			case "post-old-active":
				r.Scheduled.PostWrite.OldConnections.Active = 1
			case "post-new-unused":
				r.Scheduled.PostWrite.NewConnections.Active = 0
			case "post-clock-missing":
				r.Scheduled.PostWrite.Primary.ClusterTime.Seconds = 0
			case "post-clock-stale":
				r.Scheduled.PostWrite.Primary.ClusterTime.Seconds -= 31
			case "post-primary-foreign":
				r.Scheduled.PostWrite.Primary.Node = "foreign.internal:27017"
			case "post-after-record":
				r.Scheduled.PostWrite.Primary.ObservedAt = r.RecordedAt.Add(time.Nanosecond)
			case "schema":
				r.Schema = "future"
			case "request":
				r.RequestSHA256 = strings.Repeat("e", 64)
			case "delegation-digest":
				r.DelegationSHA256 = strings.Repeat("e", 64)
			case "intent-digest":
				r.IntentSHA256 = strings.Repeat("0", 64)
			case "original-receipt":
				original.Profiles[0].Secret.Version += "0"
			case "handover":
				report.Converged = false
			case "grant-approval":
				g.ApprovalSHA256 = strings.Repeat("e", 64)
			case "grant-authorization":
				g.AuthorizationSHA256 = strings.Repeat("e", 64)
			case "grant-profile":
				g.Profile = "foreign"
			case "grant-policy":
				g.RecentUseSeconds = 0
			case "grant-expiry":
				g.ScheduleBefore = g.IssuedAt.Add(time.Minute)
			case "grant-scope":
				g.OldUserID = g.NewUserID
			case "configuration":
				r.Desired.Users = r.Desired.Users[1:]
			case "role":
				r.Desired.Old.Role = "read"
			case "database":
				r.Desired.New.Databases = []string{"foreign"}
			case "idle-exception":
				r.Desired.AllowIdle = true
			case "mode":
				r.Desired.Mode = "lock-now"
			case "old-uuid":
				i.Old.UserID = i.New.UserID
			case "new-uuid":
				i.New.UserID = i.Old.UserID
			case "old-owner":
				i.Old.OperationID = "op-ffffffffffffffff"
			case "new-owner":
				i.New.OperationID = "op-ffffffffffffffff"
			case "node":
				i.MemberDNS = "foreign.invalid"
			case "deadline":
				i.LockAfter = i.LockAfter.Add(time.Millisecond)
			case "old-active":
				i.OldConnections.Active = 1
			case "old-idle":
				i.OldConnections.Idle = 1
			case "new-unused":
				i.NewConnections.Active = 0
			case "old-count-negative":
				i.OldConnections.Active = -1
			case "new-count-overflow":
				i.NewConnections.Active = 10001
			case "before-command":
				i.StartedAt = at.Add(-time.Nanosecond)
			case "boundary-before-command":
				i.AdministrativeBoundary.ObservedAt = at.Add(-time.Nanosecond)
			case "sample-before-command":
				i.OldConnections.StartedAt = at.Add(-time.Nanosecond)
			case "desired-before-command":
				r.Desired.OldBefore.ObservedAt = at.Add(-time.Nanosecond)
			case "intent-record-before-intent":
				r.IntentRecordedAt = at.Add(-time.Nanosecond)
			case "future-record":
				r.RecordedAt = at.Add(time.Nanosecond)
			case "future-completion":
				completed = at.Add(time.Nanosecond)
			case "completion-before-command":
				completed = at.Add(-time.Nanosecond)
			case "expired":
				now = g.ScheduleBefore
			case "old-locked":
				r.Scheduled.Old.State = "authorizationLocked"
			case "old-unchanged":
				r.Scheduled.Old.DocumentSHA256 = i.Old.DocumentSHA256
			case "new-changed":
				r.Scheduled.New.DocumentSHA256 = strings.Repeat("e", 64)
			case "post-before-intent":
				r.Scheduled.Old.ObservedAt = at.Add(-time.Nanosecond)
			case "timezone":
				started = started.In(time.FixedZone("not-UTC", 0))
			case "missing-start":
				started = time.Time{}
			}
			// Recompute transportable hashes after semantic changes: rejection
			// must not depend on stale checksums hiding a weak identity check.
			if fault != "delegation-digest" {
				r.DelegationSHA256 = maintenanceDigest(marshal(g))
			}
			i.ConfigurationSHA256 = maintenanceDigest(marshal(r.Desired))
			if fault == "intent-config" {
				i.ConfigurationSHA256 = strings.Repeat("e", 64)
			}
			r.ResultSHA256 = maintenanceDigest(marshal(applicationGraceScheduledRecord{"HostApplicationGraceScheduledV2", r.IntentSHA256, r.Scheduled, r.RecordedAt}))
			if fault == "result-digest" {
				r.ResultSHA256 = strings.Repeat("e", 64)
			}
			if r.MatchesOriginal(request, g, history.desired, original, report, started, completed, now) != (fault == "none") {
				t.Fatal("scheduling result decision", fault)
			}
		})
	}
}
