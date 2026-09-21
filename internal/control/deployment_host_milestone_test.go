// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type initializationReportFixture struct {
	Schema                   string                            `json:"schema"`
	Heartbeat                hostoperation.PBMHeartbeatReceipt `json:"heartbeat"`
	BackupProtectionVerified bool                              `json:"backupProtectionVerified"`
	ClaimReleased            bool                              `json:"claimReleased"`
}

func initializationReport(t *testing.T, a *deploymentHostAdmission, clock *coordinatorClock) initializationReportFixture {
	t.Helper()
	var admission hostoperation.InitializationAdmission
	if json.Unmarshal(a.document, &admission) != nil {
		t.Fatal("fixture")
	}
	at := clock.Now().UTC()
	first := hostmongo.Snapshot{ReplicaSet: admission.Request.ReplicaSet, Node: admission.Request.MemberDNS + ":27017", RegistryID: strings.Repeat("1", 24), PBMVersion: "2.15.0", MongoVersion: "8.0.32", Heartbeat: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ClusterTime: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ObservedAt: at}
	second := first
	second.ObservedAt = at.Add(time.Second)
	second.Heartbeat.Increment++
	second.ClusterTime = second.Heartbeat
	clock.Advance(2 * time.Second)
	heartbeat := hostoperation.PBMHeartbeatReceipt{Schema: "HostPBMHeartbeatV1", ClaimSHA256: a.claim, ContainerID: strings.Repeat("a", 64), First: first, Second: second, VerifiedAt: clock.Now().UTC()}
	return initializationReportFixture{"HostControllerInitializationV1", heartbeat, false, false}
}
func milestoneFrame(t *testing.T, kind string, report any) hostoperation.ControllerFrame {
	t.Helper()
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return hostoperation.ControllerFrame{Kind: kind, Document: raw}
}
func readyFrame(t *testing.T, claim string) hostoperation.ControllerFrame {
	return milestoneFrame(t, "protection-ready", struct {
		Schema      string `json:"schema"`
		ClaimSHA256 string `json:"claimSHA256"`
	}{"HostControllerProtectionReadyV1", claim})
}
func TestDeploymentMilestonesRecordOrderedInitializationWithoutProtectionClaim(t *testing.T) {
	a, _, _, clock := admittedDeployment(t)
	frame := milestoneFrame(t, "initialized", initializationReport(t, a, clock))
	if err := a.ObserveHostFrame(context.Background(), frame); err != nil {
		t.Fatal(err)
	}
	if !a.initialized || a.protectionReady {
		t.Fatal("milestone state conflated")
	}
	if err := a.ObserveHostFrame(context.Background(), readyFrame(t, a.claim)); err != nil {
		t.Fatal(err)
	}
	if !a.protectionReady || len(a.records) != 4 {
		t.Fatal("milestones not durably recorded")
	}
	if err := a.ObserveHostFrame(context.Background(), frame); err == nil {
		t.Fatal("initialization replay accepted")
	}
}
func TestDeploymentMilestonesRejectMisboundAndPrematureReports(t *testing.T) {
	for _, fault := range []string{"claim", "container", "identity", "versions", "stale", "protected", "released", "unknown", "duplicate", "signature", "ready-first", "wrong-ready", "unsolicited-result", "expired", "clock-regressed", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			a, _, _, clock := admittedDeployment(t)
			report := initializationReport(t, a, clock)
			switch fault {
			case "claim":
				report.Heartbeat.ClaimSHA256 = strings.Repeat("e", 64)
			case "container":
				report.Heartbeat.ContainerID = "invalid"
			case "identity":
				report.Heartbeat.First.Node = "other.example.invalid:27017"
				report.Heartbeat.Second.Node = report.Heartbeat.First.Node
			case "versions":
				report.Heartbeat.First.MongoVersion = "7.0.0"
				report.Heartbeat.Second.MongoVersion = "7.0.0"
			case "stale":
				report.Heartbeat.VerifiedAt = report.Heartbeat.First.ObservedAt.Add(-time.Second)
			case "protected":
				report.BackupProtectionVerified = true
			case "released":
				report.ClaimReleased = true
			}
			frame := milestoneFrame(t, "initialized", report)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "unknown":
				frame.Document = append([]byte(`{"unknown":true,`), frame.Document[1:]...)
			case "duplicate":
				frame.Document = append([]byte(`{"schema":"HostControllerInitializationV1",`), frame.Document[1:]...)
			case "signature":
				frame.Signature = []byte("unexpected")
			case "ready-first":
				frame = readyFrame(t, a.claim)
			case "wrong-ready":
				if err := a.ObserveHostFrame(ctx, frame); err != nil {
					t.Fatal(err)
				}
				frame = readyFrame(t, strings.Repeat("e", 64))
			case "unsolicited-result":
				frame = milestoneFrame(t, "protection-result", struct{}{})
			case "expired":
				clock.Advance(30 * time.Second)
			case "clock-regressed":
				clock.Advance(-10 * time.Second)
			case "canceled":
				cancel()
			}
			before := len(a.records)
			if err := a.ObserveHostFrame(ctx, frame); err == nil || len(a.records) != before {
				t.Fatal("invalid report accepted or persisted")
			}
			if err := a.ObserveHostFrame(context.Background(), frame); err == nil {
				t.Fatal("failed milestone handler resumed")
			}
		})
	}
}
