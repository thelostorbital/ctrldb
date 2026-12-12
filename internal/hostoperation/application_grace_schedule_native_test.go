// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestApplicationGraceSchedulingJournalFeedsWorkerHistory(t *testing.T) {
	root, pin, record, history, storage, at := graceScheduleFixture(t)
	var absent *applicationGraceSchedulingState
	if absent.check(root) != nil {
		t.Fatal("absent schedule refused")
	}
	original, err := observeCompletedAutomationRecords(root, storage, at)
	if err != nil {
		t.Fatal(err)
	}
	p := &applicationGraceSchedulingState{}
	if p.write(root, 1, record) == nil {
		t.Fatal("result before intent")
	}
	if p.write(root, 0, record) != nil || p.check(root) != nil {
		t.Fatal("intent persistence")
	}
	if _, err := observeCompletedAutomationRecords(root, storage, at); err == nil {
		t.Fatal("pending metadata update reported quiescent")
	}
	if absent.check(root) == nil || (&applicationGraceSchedulingState{}).check(root) == nil {
		t.Fatal("fresh custody adopted pending intent")
	}
	if _, err := loadApplicationGraceScheduledHistory(root, pin, record.Retirement.AuthorizationSHA256, history, storage, at); err == nil {
		t.Fatal("worker accepted partial schedule")
	}
	i := record.Retirement.Intent
	result := applicationGraceScheduledRecord{"HostApplicationGraceScheduledV2", maintenanceDigest(p.files[0].data), hostmongo.ApplicationRotationRetired{Intent: i, Old: i.Old, New: i.New, PostWrite: rotationPostWriteFixture(i, at)}, at}
	result.Scheduled.Old.DocumentSHA256 = strings.Repeat("5", 64)
	if p.write(root, 1, result) != nil {
		t.Fatal("result persistence")
	}
	loaded, err := loadApplicationGraceScheduledHistory(root, pin, record.Retirement.AuthorizationSHA256, history, storage, at.Add(24*time.Hour))
	if err != nil || loaded.result != result || loaded.check(root) != nil {
		t.Fatal("worker rejected complete signed history", err)
	}
	p.schedule = &loaded.schedule
	p.started = at
	p.retired = &result.Scheduled
	p.requestSHA256 = loaded.schedule.request.SHA256()
	p.desired = record.Retirement.Desired
	desiredRaw, err := json.Marshal(p.desired)
	if err != nil {
		t.Fatal(err)
	}
	p.configurationSHA256 = maintenanceDigest(desiredRaw)
	receipt, err := p.completedResult(root, at)
	if err != nil || receipt.Schema != "HostApplicationGraceSchedulingResultV2" || receipt.RequestSHA256 != p.requestSHA256 || receipt.DelegationSHA256 != loaded.schedule.scope.DelegationSHA256 || receipt.Scheduled != result.Scheduled || receipt.IntentSHA256 != maintenanceDigest(p.files[0].data) || receipt.ResultSHA256 != maintenanceDigest(p.files[1].data) || receipt.IntentRecordedAt != record.Retirement.RecordedAt || receipt.RecordedAt != result.RecordedAt {
		t.Fatal("complete result lost durable evidence", err)
	}
	grant, err := verifyApplicationGraceDelegation(root, pin, record.DelegationEnvelope)
	if err != nil || !receipt.MatchesOriginal(loaded.schedule.request, grant.value, history.desired, history.receipt, record.Retirement.Handover, at, at, at) {
		t.Fatal("durable native result failed original-history validation", err)
	}
	receiptRaw, err := json.Marshal(receipt.Desired)
	if err != nil || string(receiptRaw) != string(desiredRaw) {
		t.Fatal("configuration observations changed")
	}
	if len(receipt.Desired.Users) == 0 {
		t.Fatal("missing inventory fixture")
	}
	receipt.Desired.Users[0].Name = "changed"
	if p.desired.Users[0].Name == "changed" {
		t.Fatal("response aliases retained inventory")
	}
	for _, fault := range []string{"missing-intent", "missing-result", "missing-schedule", "missing-retired", "request", "configuration", "desired", "result", "future-result", "expired", "missing-start", "old-intent"} {
		t.Run("completed-result/"+fault, func(t *testing.T) {
			changed := *p
			now := at
			switch fault {
			case "missing-intent":
				changed.files[0] = nil
			case "missing-result":
				changed.files[1] = nil
			case "missing-schedule":
				changed.schedule = nil
			case "missing-retired":
				changed.retired = nil
			case "request":
				changed.requestSHA256 = strings.Repeat("0", 64)
			case "configuration":
				changed.configurationSHA256 = strings.Repeat("0", 64)
			case "desired":
				changed.desired.OldBefore.ObservedAt = at.Add(-time.Second)
			case "result":
				r := *p.retired
				r.Old.DocumentSHA256 = strings.Repeat("0", 64)
				changed.retired = &r
			case "future-result":
				now = at.Add(-time.Nanosecond)
			case "expired":
				now = p.schedule.scheduleBefore
			case "missing-start":
				changed.started = time.Time{}
			case "old-intent":
				changed.started = at.Add(time.Nanosecond)
				now = changed.started
			}
			if got, err := changed.completedResult(root, now); err == nil || got.Schema != "" || got.ResultSHA256 != "" {
				t.Fatal("incomplete or inconsistent evidence returned success")
			}
		})
	}
	completed, err := observeCompletedAutomationRecords(root, storage, at.Add(24*time.Hour))
	if err != nil || completed.Digest == original.Digest || completed.CompletedRuns != original.CompletedRuns {
		t.Fatal("completed scheduling not included in quiescence", err)
	}
	if p.write(root, 0, record) == nil || p.write(root, 1, result) == nil || absent.check(root) == nil {
		t.Fatal("completed schedule reused")
	}
}
func TestApplicationGraceSchedulingJournalRejectsTamperAndUnownedState(t *testing.T) {
	for _, fault := range []string{"unknown", "missing", "replacement", "content", "mode", "symlink", "unowned-result"} {
		t.Run(fault, func(t *testing.T) {
			root, _, record, _, _, _ := graceScheduleFixture(t)
			p := &applicationGraceSchedulingState{}
			if p.write(root, 0, record) != nil {
				t.Fatal("write")
			}
			var err error
			switch fault {
			case "unknown":
				err = root.WriteFile("application-grace.schedule-partial.json", []byte("{}"), 0600)
			case "missing":
				err = root.Remove(graceScheduleNames[0])
			case "replacement":
				err = root.Rename(graceScheduleNames[0], "saved.json")
				if err == nil {
					err = root.WriteFile(graceScheduleNames[0], p.files[0].data, 0400)
				}
			case "content":
				err = root.Chmod(graceScheduleNames[0], 0600)
				if err == nil {
					err = root.WriteFile(graceScheduleNames[0], []byte("{}"), 0600)
				}
			case "mode":
				err = root.Chmod(graceScheduleNames[0], 0644)
			case "symlink":
				err = root.Rename(graceScheduleNames[0], "saved.json")
				if err == nil {
					err = root.Symlink("saved.json", graceScheduleNames[0])
				}
			case "unowned-result":
				err = root.WriteFile(graceScheduleNames[1], []byte("{}"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if p.check(root) == nil || p.write(root, 1, record) == nil {
				t.Fatal("changed journal allowed continuation")
			}
		})
	}
}

// Pure intent binding fixtures do not substitute for native scheduling custody.
func TestApplicationGraceSchedulingIntentBindsFreshNativeRead(t *testing.T) {
	root, pin, record, _, _, at := graceScheduleFixture(t)
	request, err := VerifyApplicationRotationEnvelope(root, pin, record.Retirement.RequestEnvelope, at)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := verifyApplicationGraceDelegation(root, pin, record.DelegationEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	p := &applicationGraceSchedulingState{started: at, desired: record.Retirement.Desired}
	d := &enrolledDatabase{id: hostmongo.Identity{ReplicaSet: record.Retirement.Intent.ReplicaSet, MemberDNS: record.Retirement.Intent.MemberDNS}}
	a := &applicationGraceSchedulingAuthority{session: &ApplicationRotationCustody{request: request, graceDelegation: &grant}, database: d, state: p}
	for _, fault := range []string{"none", "foreign-node", "before-attempt", "boundary-before-attempt", "old-sample-before-attempt", "new-sample-before-attempt", "deadline", "mode", "old-use", "expired"} {
		t.Run(fault, func(t *testing.T) {
			i := record.Retirement.Intent
			now := at
			switch fault {
			case "foreign-node":
				i.MemberDNS = "foreign.invalid"
			case "before-attempt":
				i.StartedAt = at.Add(-time.Nanosecond)
			case "boundary-before-attempt":
				i.AdministrativeBoundary.ObservedAt = at.Add(-time.Nanosecond)
			case "old-sample-before-attempt":
				i.OldConnections.StartedAt = at.Add(-time.Nanosecond)
			case "new-sample-before-attempt":
				i.NewConnections.StartedAt = at.Add(-time.Nanosecond)
			case "deadline":
				i.LockAfter = i.LockAfter.Add(time.Millisecond)
			case "mode":
				i.Mode = "lock-now"
			case "old-use":
				i.OldConnections.Idle = 1
			case "expired":
				now = grant.value.ScheduleBefore
			}
			if a.matchesIntent(i, now) != (fault == "none") {
				t.Fatal("intent binding", fault)
			}
		})
	}
}
func TestApplicationGraceSchedulingRequiresNativeCustodyWithoutWriting(t *testing.T) {
	root, _, _, _, _, _ := graceScheduleFixture(t)
	for _, ctx := range []context.Context{nil, context.Background()} {
		for _, a := range []*applicationGraceSchedulingAuthority{nil, {state: &applicationGraceSchedulingState{}}} {
			if a.BeforeApplicationRotationRetirement(ctx, hostmongo.ApplicationRotationRetirementIntent{}) == nil || a.RevalidateApplicationRotationRetirement(ctx, hostmongo.ApplicationRotationRetirementIntent{}) == nil || a.RecordApplicationRotationRetired(ctx, hostmongo.ApplicationRotationRetired{}) == nil {
				t.Fatal("missing native custody accepted")
			}
		}
		for _, s := range []*ApplicationRotationCustody{nil, {root: root}} {
			if _, err := s.scheduleGrace(ctx); err == nil {
				t.Fatal("missing native scheduling accepted")
			}
		}
	}
	for _, name := range graceScheduleNames {
		if _, err := root.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("refusal wrote schedule")
		}
	}
	var p *applicationGraceSchedulingState
	if p.check(nil) == nil || p.write(root, 0, json.RawMessage("{}")) == nil {
		t.Fatal("missing journal accepted")
	}
}
