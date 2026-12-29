// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestPBMHeartbeatPollingOnlyWaitsForInitialAbsenceOrUnchangedClock(t *testing.T) {
	now := time.Now().UTC()
	first := hostmongo.Snapshot{ReplicaSet: "example", Node: "db.example.internal:27017", RegistryID: "1234567890abcdef12345678", PBMVersion: "2.15.0", MongoVersion: "8.0.32", Heartbeat: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, ClusterTime: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, ObservedAt: now}
	second := first
	second.Heartbeat.Increment++
	second.ClusterTime = second.Heartbeat
	second.ObservedAt = now.Add(12 * time.Second)
	for _, fault := range []string{"none", "empty then success", "unchanged then success", "malformed", "lost authority", "registry drift", "clock regression", "registry disappeared", "cancelled", "stalled"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, waits := 0, 0
			if fault == "cancelled" {
				cancel()
			}
			observe := func(context.Context) (hostmongo.Snapshot, error) {
				calls++
				if fault == "malformed" {
					return hostmongo.Snapshot{}, errors.New("malformed provider")
				}
				if fault == "lost authority" {
					return hostmongo.Snapshot{}, errEngineInstall
				}
				if fault == "empty then success" && calls == 1 {
					return hostmongo.Snapshot{}, hostmongo.ErrPending
				}
				firstCall := calls == 1 || fault == "empty then success" && calls == 2
				if firstCall {
					return first, nil
				}
				got := second
				switch fault {
				case "registry drift":
					got.RegistryID = "different"
				case "clock regression":
					got.Heartbeat.Seconds--
				case "registry disappeared":
					return hostmongo.Snapshot{}, hostmongo.ErrPending
				case "unchanged then success":
					if calls == 2 {
						got.Heartbeat = first.Heartbeat
					}
				case "stalled":
					got.Heartbeat = first.Heartbeat
				}
				return got, nil
			}
			wait := func(context.Context) error {
				waits++
				if waits == 4 {
					cancel()
					return errEngineInstall
				}
				return nil
			}
			a, b, err := advancingHeartbeat(ctx, observe, now.Add(-time.Second), wait)
			success := fault == "none" || fault == "empty then success" || fault == "unchanged then success"
			if success {
				if err != nil || a != first || b != second {
					t.Fatal("valid heartbeat progress rejected", err)
				}
				return
			}
			if err == nil || a != (hostmongo.Snapshot{}) || b != (hostmongo.Snapshot{}) {
				t.Fatal("failed heartbeat claimed success")
			}
			if (fault == "malformed" || fault == "lost authority") && (calls != 1 || waits != 0) {
				t.Fatal("invalid state retried")
			}
			if fault == "cancelled" && calls != 0 {
				t.Fatal("cancelled poll queried provider")
			}
			if fault == "registry disappeared" && (calls != 2 || waits != 1) {
				t.Fatal("lost registry identity retried")
			}
		})
	}
}

func TestPBMHeartbeatRefusesReceiptFixtureWithoutNativeProcess(t *testing.T) {
	a, _ := pbmReceiptFixture(t)
	a.job = &engineJob{}
	a.running = &hostdocker.ServiceRunningReceipt{PID: 4242}
	s := &StartedPBM{inputs: a.inputs, authority: a}
	if _, err := s.VerifyHeartbeat(context.Background()); err == nil {
		t.Fatal("receipt fixture substituted for native process")
	}
	c := a.inputs.inputs.claim
	for _, name := range []string{"pbm.heartbeat.intent.json", "pbm.heartbeat.result.json", "pbm.heartbeat.report.intent.json", "pbm.heartbeat.report.result.json"} {
		if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("refusal wrote heartbeat evidence")
		}
	}
	if c.active != "mdb-pbm-init" {
		t.Fatal("refusal released continuous claim")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if heartbeatWait(ctx) == nil {
		t.Fatal("cancelled wait continued")
	}
	for _, empty := range []*StartedPBM{nil, {}, {inputs: &StagedPBMInputs{}}} {
		if _, err := empty.VerifyHeartbeat(context.Background()); err == nil {
			t.Fatal("missing ownership admitted")
		}
	}
}

// Filesystem receipt custody only; this does not fabricate live heartbeat proof.
func TestPBMHeartbeatEvidenceCannotBeReplacedOrChanged(t *testing.T) {
	for _, name := range []string{"pbm.heartbeat.intent.json", "pbm.heartbeat.result.json", "pbm.heartbeat.report.intent.json", "pbm.heartbeat.report.result.json"} {
		t.Run(name, func(t *testing.T) {
			a, _ := pbmReceiptFixture(t)
			c := a.inputs.inputs.claim
			var err error
			for target, destination := range map[string]*jobEvidence{"creation-fixture.json": &a.creationEvidence, "start-fixture.json": &a.startEvidence, "running-fixture.json": &a.runningEvidence, "pbm.heartbeat.intent.json": &a.heartbeatIntent, "pbm.heartbeat.result.json": &a.heartbeatEvidence, "pbm.heartbeat.report.intent.json": &a.heartbeatReportIntent, "pbm.heartbeat.report.result.json": &a.heartbeatReportEvidence} {
				*destination, err = pbmWrite(c, target, map[string]string{"schema": "receipt-custody-fixture"})
				if err != nil {
					t.Fatal(err)
				}
			}
			if a.verifyRecordsLocked() != nil {
				t.Fatal("original receipts rejected")
			}
			if err := c.root.WriteFile(name, []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
			if a.verifyRecordsLocked() == nil {
				t.Fatal("heartbeat evidence drift accepted")
			}
		})
	}
}

func TestHeartbeatReportUsesFreshPairWithoutLosingInitializationIdentity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	old := hostmongo.Snapshot{ReplicaSet: "example", Node: "db.example.internal:27017", RegistryID: "1234567890abcdef12345678", PBMVersion: "2.15.0", MongoVersion: "8.0.32", Heartbeat: hostmongo.Timestamp{Seconds: uint32(now.Unix() - 80)}, ClusterTime: hostmongo.Timestamp{Seconds: uint32(now.Unix() - 80)}, ObservedAt: now.Add(-80 * time.Second)}
	original := PBMHeartbeatReceipt{First: old, Second: old, VerifiedAt: now.Add(-70 * time.Second)}
	first := old
	first.ObservedAt = now.Add(-10 * time.Second)
	first.Heartbeat.Seconds = uint32(now.Unix() - 10)
	first.ClusterTime = first.Heartbeat
	second := first
	second.ObservedAt = now
	second.Heartbeat.Seconds = uint32(now.Unix())
	second.ClusterTime = second.Heartbeat
	id := hostmongo.Identity{ReplicaSet: "example", MemberDNS: "db.example.internal"}
	if hostmongo.VerifyHeartbeatReport(original.First, original.Second, id, now.Add(-time.Hour), original.VerifiedAt, now) == nil {
		t.Fatal("stale initialization receipt accepted")
	}
	if !heartbeatContinues(original, first) || hostmongo.VerifyHeartbeatReport(first, second, id, now.Add(-time.Hour), now, now) != nil {
		t.Fatal("fresh original-registry report refused")
	}
	for _, fault := range []string{"registry", "node", "replica set", "heartbeat regression", "cluster regression", "old observation"} {
		t.Run(fault, func(t *testing.T) {
			got := first
			switch fault {
			case "registry":
				got.RegistryID = "abcdef123456789012345678"
			case "node":
				got.Node = "other.example.internal:27017"
			case "replica set":
				got.ReplicaSet = "other"
			case "heartbeat regression":
				got.Heartbeat.Seconds = old.Heartbeat.Seconds - 1
			case "cluster regression":
				got.ClusterTime.Seconds = old.ClusterTime.Seconds - 1
			case "old observation":
				got.ObservedAt = original.VerifiedAt
			}
			if heartbeatContinues(original, got) {
				t.Fatal("refresh accepted drift or regression")
			}
		})
	}
}

func TestHeartbeatReportRefusesMissingOriginalEvidenceWithoutWrites(t *testing.T) {
	a, _ := pbmReceiptFixture(t)
	a.job = &engineJob{}
	a.running = &hostdocker.ServiceRunningReceipt{PID: 4242}
	s := &StartedPBM{inputs: a.inputs, authority: a}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if _, err := s.reportHeartbeat(ctx, PBMHeartbeatReceipt{}); err == nil {
			t.Fatal("unverified original heartbeat admitted report")
		}
	}
	for _, name := range []string{"pbm.heartbeat.report.intent.json", "pbm.heartbeat.report.result.json"} {
		if _, err := a.inputs.inputs.claim.root.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("refused report wrote evidence")
		}
	}
	if a.heartbeatReportAttempted {
		t.Fatal("pre-admission refusal consumed report")
	}
}
