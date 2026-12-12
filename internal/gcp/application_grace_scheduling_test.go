// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func checkRotationSchedulingController(t *testing.T, session *ApplicationRotationHost, owner *control.DeploymentOwnership, approval control.DeploymentApproval, key ed25519.PrivateKey, peer *rotationHostSSHPeer, fault string) bool {
	t.Helper()
	evidence, err := owner.Observe(context.Background())
	now := time.Now().UTC()
	if err != nil || !rotationSchedulingOwnerMatches(evidence, session.state.request, now) {
		t.Fatal("current scheduling owner", err)
	}
	foreign := session.state.request
	foreign.AcquisitionSHA256 = strings.Repeat("f", 64)
	if rotationSchedulingOwnerMatches(evidence, foreign, now) {
		t.Fatal("foreign ownership acquisition matched")
	}
	until := session.state.graceAdmission.value.ScheduleBefore
	if session.state.until.Before(until) {
		until = session.state.until
	}
	command, err := session.DraftCommand("schedule-grace", nil, until)
	if err != nil {
		t.Fatal("draft scheduling", err)
	}
	signed := signRotationHostCommand(t, key, command)
	before := peer.calls.Load()
	if fault == "grace-schedule-generic" {
		if _, err := session.Exchange(context.Background(), signed, func(context.Context, hostoperation.ApplicationRotationCommandResult) error { return nil }); err == nil || peer.calls.Load() != before || session.state.graceScheduling != nil {
			t.Fatal("generic exchange dispatched mutation")
		}
		return false
	}
	if fault == "grace-schedule-no-owner" {
		owner = nil
	}
	receipt, err := session.ScheduleGrace(context.Background(), owner, approval, signed)
	want := fault == "grace-schedule" || strings.HasPrefix(fault, "grace-schedule-secret-disable")
	if (err == nil) != want {
		j := session.state.graceScheduling
		count := 0
		if j != nil {
			count = len(j.records)
		}
		t.Fatalf("scheduling result: %v, journal records %d, host calls %d", err, count, peer.calls.Load()-before)
	}
	if fault == "grace-schedule-no-owner" {
		if peer.calls.Load() != before || session.state.graceScheduling != nil {
			t.Fatal("owner refusal dispatched or reserved scheduling")
		}
		return false
	}
	j := session.state.graceScheduling
	if j == nil || !j.check() || peer.calls.Load() != before+1 {
		t.Fatal("missing journal or unexpected dispatch count")
	}
	if want {
		if len(j.records) != 5 || receipt.Schema != "HostApplicationGraceSchedulingResultV2" || receipt.RequestSHA256 != command.RequestSHA256 {
			t.Fatal("accepted scheduling lacks verified evidence")
		}
		// Returned inventory must not mutate durable evidence.
		saved := append([]byte(nil), j.records["result"].data...)
		receipt.Desired.Users[0].Name = "changed"
		if string(saved) != string(j.records["result"].data) || !j.check() {
			t.Fatal("returned receipt aliases journal")
		}
		if strings.HasPrefix(fault, "grace-schedule-secret-disable") {
			return checkRotationSecretDisableController(t, session, owner, approval, fault)
		}
		return true
	}
	if len(j.records) != 4 || receipt.Schema != "" || !session.state.closed {
		t.Fatal("uncertain scheduling claimed verified success")
	}
	if _, err := session.ScheduleGrace(context.Background(), owner, approval, signed); err == nil || peer.calls.Load() != before+1 {
		t.Fatal("uncertain scheduling retried")
	}
	return false
}

func rotationSchedulingOwnerFixture(t *testing.T, h *ApplicationHistory, review hostoperation.ApplicationRotationReview) (hostoperation.ApplicationRotationRequest, control.DeploymentApproval, *control.DeploymentOwnership) {
	t.Helper()
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareApplicationRotationApproval(raw, review.OperationID, review.Account, backupHash(raw), review.Environment, review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Now().UTC() }
	store, err := control.NewEnvironmentLockStore(control.NewMemoryControlStoreWithClock(clock), a.Scope().Environment)
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: a.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "rotation.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: h.source.directory, Store: store, Revalidator: &resizeAdmissionFixture{now: clock()}, CLIVersion: "v0.0.0-test", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Stop(context.Background()) })
	owner, err := control.BindDeploymentOwnership(context.Background(), manager, a.Scope())
	if err != nil {
		t.Fatal(err)
	}
	raw, err = owner.ApplicationRotationHostRequest(context.Background(), a)
	var request hostoperation.ApplicationRotationRequest
	if err != nil || !canonicalGrowthRecord(raw, &request) {
		t.Fatal("owned request", err)
	}
	return request, a, owner
}

// This peer substitutes MongoDB execution, while the controller uses real signed
// command framing, original history, retained handover, ownership and local journal.
func rotationSchedulingHostResult(t *testing.T, h *ApplicationHistory, command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest, grant hostoperation.ApplicationGraceDelegation, report hostoperation.ApplicationRotationHandoverObservation, invalid bool) []byte {
	t.Helper()
	prefix := "application-rotation-" + request.Review.OperationID + "-grace-schedule"
	for _, slot := range []string{"intent", "dispatch"} {
		if raw, err := os.ReadFile(filepath.Join(h.source.directory.Path(), prefix+"."+slot+".json")); err != nil || !json.Valid(raw) {
			t.Error("scheduling reached peer without durable controller record", slot, err)
			return []byte("null")
		}
	}
	access, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil || report.Second == nil {
		t.Error("schedule fixture inputs", err)
		return []byte("null")
	}
	now := time.Now().UTC()
	d := hostmongo.ApplicationRotationRetirement{OperationID: request.Review.OperationID, Mode: "after-grace", GraceHours: 24, AllowIdle: request.Review.Lifecycle.AllowIdle}
	for index, profile := range access.Profiles() {
		original, pair := h.receipt.Profiles[index], report.Second.Users.Pairs[index]
		a := hostmongo.ApplicationUser{Name: profile.User, Role: profile.Role, Databases: profile.Databases, OperationID: original.Identity.OperationID}
		b := hostmongo.ApplicationUser{Name: profile.StandbyUser, Role: profile.Role, Databases: profile.Databases, OperationID: original.Standby.OperationID}
		d.Users = append(d.Users, a, b)
		if profile.Name == request.Review.Profile {
			d.Old, d.New, d.OldBefore, d.NewBefore = a, b, pair.A, pair.B
			if request.Review.ActiveUser == b.Name {
				d.Old, d.New, d.OldBefore, d.NewBefore = b, a, pair.B, pair.A
			}
		}
	}
	d.OldBefore.ObservedAt, d.NewBefore.ObservedAt = now, now
	desiredRaw, _ := json.Marshal(d)
	config := h.grant.Configuration()
	connections := hostmongo.ApplicationConnections{ReplicaSet: config.ReplicaSet, Node: config.MemberDNS, User: d.Old.Name, AuthDB: "admin", StartedAt: now, ObservedAt: now}
	i := hostmongo.ApplicationRotationRetirementIntent{OperationID: d.OperationID, ConfigurationSHA256: backupHash(desiredRaw), ReplicaSet: config.ReplicaSet, MemberDNS: config.MemberDNS, Mode: d.Mode, LockAfter: now.Truncate(time.Millisecond).Add(24 * time.Hour), Old: d.OldBefore, New: d.NewBefore, OldConnections: connections, NewConnections: connections, StartedAt: now, AdministrativeBoundary: hostmongo.ApplicationAdministrativeBoundary{Schema: "HostApplicationAdministrativeBoundaryV1", OperationID: request.Review.ApplyOperationID, ReplicaSet: config.ReplicaSet, Node: config.MemberDNS, InventorySHA256: strings.Repeat("a", 64), ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}}
	i.NewConnections.User, i.NewConnections.Active = d.New.Name, 1
	grantRaw, _ := json.Marshal(grant)
	r := hostoperation.ApplicationGraceSchedulingResult{Schema: "HostApplicationGraceSchedulingResultV2", RequestSHA256: command.RequestSHA256, DelegationSHA256: backupHash(grantRaw), Desired: d, Scheduled: hostmongo.ApplicationRotationRetired{Intent: i, Old: i.Old, New: i.New, PostWrite: rotationPostWriteFixture(i, now)}, IntentSHA256: backupHash([]byte("synthetic native intent")), IntentRecordedAt: now, RecordedAt: now}
	r.Scheduled.Old.DocumentSHA256 = backupHash([]byte("synthetic scheduled old metadata"))
	if invalid {
		r.Scheduled.Old.UserID = r.Scheduled.New.UserID
	}
	resultRaw, _ := json.Marshal(struct {
		Schema       string                               `json:"schema"`
		IntentSHA256 string                               `json:"intentSHA256"`
		Scheduled    hostmongo.ApplicationRotationRetired `json:"scheduled"`
		RecordedAt   time.Time                            `json:"recordedAt"`
	}{"HostApplicationGraceScheduledV2", r.IntentSHA256, r.Scheduled, now})
	r.ResultSHA256 = backupHash(resultRaw)
	raw, _ := json.Marshal(r)
	return raw
}

func TestApplicationGraceSchedulingJournalRejectsAdoptionAndTampering(t *testing.T) {
	for _, fault := range []string{"none", "partial", "unknown", "replaced", "content", "mode", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			path, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			directory, err := control.NewStateDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(directory.Path())
			if err != nil {
				t.Fatal(err)
			}
			fresh := func() *applicationGraceSchedulingJournal {
				return &applicationGraceSchedulingJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-op-aaaaaaaaaaaaaaaa-grace-schedule", records: map[string]deploymentLockJournalFile{}}}
			}
			j := fresh()
			if j.writeNext("dispatch", struct{}{}) == nil || j.writeNext("intent", struct{}{}) != nil || !j.check() {
				t.Fatal("journal order")
			}
			if fresh().writeNext("intent", struct{}{}) == nil {
				t.Fatal("existing journal adopted")
			}
			switch fault {
			case "partial":
				err = os.WriteFile(j.path("dispatch"), []byte("{"), 0600)
			case "unknown":
				err = os.WriteFile(j.path("foreign"), []byte("{}"), 0600)
			case "replaced", "symlink":
				err = os.Rename(j.path("intent"), j.path("intent")+".saved")
				if err == nil {
					if fault == "symlink" {
						err = os.Symlink(j.path("intent")+".saved", j.path("intent"))
					} else {
						err = os.WriteFile(j.path("intent"), []byte("{}"), 0600)
					}
				}
			case "content":
				err = os.WriteFile(j.path("intent"), []byte("null"), 0600)
			case "mode":
				err = os.Chmod(j.path("intent"), 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if j.check() != (fault == "none") || (j.writeNext("dispatch", struct{}{}) == nil) != (fault == "none") {
				t.Fatal("altered journal permitted dispatch")
			}
			if fault == "none" {
				if j.recordOutcome(hostoperation.ApplicationRotationCommandResult{}, false, true, time.Now().UTC()) != nil || len(j.records) != 4 || fresh().writeNext("intent", struct{}{}) == nil {
					t.Fatal("ambiguous result was not durable or allowed retry")
				}
			}
		})
	}
}
