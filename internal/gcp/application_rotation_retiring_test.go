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

func checkRotationImmediateController(t *testing.T, session *ApplicationRotationHost, owner *control.DeploymentOwnership, approval control.DeploymentApproval, key ed25519.PrivateKey, peer *rotationHostSSHPeer, fault string) bool {
	t.Helper()
	s := session.state
	if s.retirementAdmission == nil || !s.retirementAdmission.accepted || !s.retirementAdmission.fresh(s, time.Now().UTC()) {
		t.Fatal("missing retained immediate retirement admission")
	}
	for _, fault := range []string{"envelope", "evidence", "recovery", "request", "expired", "mode", "newer-collection"} {
		admission := *s.retirementAdmission
		var state applicationRotationHostState
		// Only immutable inputs needed by the admission check are copied; never a mutex.
		state.history, state.public, state.request, state.recovery, state.handover, state.until, state.signed = s.history, s.public, s.request, s.recovery, s.handover, s.until, s.signed
		now := time.Now().UTC()
		if !admission.fresh(&state, now) {
			t.Fatal("copied admission fixture lacks original inputs")
		}
		switch fault {
		case "newer-collection":
			state.retirementCollected = &admission.value
		case "envelope":
			admission.envelope = []byte(`{}`)
		case "evidence":
			admission.value.SecretAccessSHA256 = strings.Repeat("f", 64)
		case "recovery":
			r := *state.recovery
			r.ValidUntil = r.ValidUntil.Add(-time.Nanosecond)
			state.recovery = &r
		case "request":
			state.request.ValidUntil = state.request.ValidUntil.Add(-time.Nanosecond)
		case "expired":
			now = admission.value.ValidUntil
		case "mode":
			review := state.request.Review
			policy := *review.Lifecycle
			policy.RetirementMode, policy.GraceHours = "after-grace", 24
			review.Lifecycle = &policy
			state.request.Review = review
		}
		if admission.fresh(&state, now) {
			t.Fatal("foreign retirement admission accepted", fault)
		}
	}
	until := s.retirementAdmission.value.ValidUntil
	if s.until.Before(until) {
		until = s.until
	}
	command, err := session.DraftCommand("retire-now", nil, until)
	if err != nil {
		t.Fatal("draft immediate retirement", err)
	}
	signed := signRotationHostCommand(t, key, command)
	before := peer.calls.Load()
	if fault == "retire-now-generic" {
		if _, err := session.Exchange(context.Background(), signed, func(context.Context, hostoperation.ApplicationRotationCommandResult) error { return nil }); err == nil || peer.calls.Load() != before || s.rotationRetiring != nil {
			t.Fatal("generic exchange dispatched immediate retirement")
		}
		return false
	}
	if fault == "retire-now-no-owner" {
		owner = nil
	}
	receipt, err := session.RetireNow(context.Background(), owner, approval, signed)
	want := fault == "retire-now" || fault == "retire-now-secret-disable"
	if (err == nil) != want {
		count := 0
		if s.rotationRetiring != nil {
			count = len(s.rotationRetiring.records)
		}
		t.Fatalf("immediate retirement result %v records %d host calls %d", err, count, peer.calls.Load()-before)
	}
	if fault == "retire-now-no-owner" {
		if peer.calls.Load() != before || s.rotationRetiring != nil {
			t.Fatal("owner refusal dispatched")
		}
		return false
	}
	j := s.rotationRetiring
	if j == nil || !j.check() || peer.calls.Load() != before+1 {
		t.Fatal("missing journal or multiple effects")
	}
	if want {
		if len(j.records) != 5 || receipt.Schema != "HostApplicationRotationRetirementReceiptV2" || receipt.RequestSHA256 != command.RequestSHA256 {
			t.Fatal("missing verified retirement")
		}
		raw := append([]byte(nil), j.records["result"].data...)
		receipt.Desired.Users[0].Name = "changed"
		if string(raw) != string(j.records["result"].data) || !j.check() {
			t.Fatal("returned receipt aliases journal")
		}
		if _, err := prepareApplicationRotationRetiring(s, owner, approval, signed, context.Background()); err == nil {
			t.Fatal("completed retirement reusable")
		}
		if _, err := applicationRotationSecretRetirement(s, time.Now().UTC()); err != nil {
			t.Fatal("verified immediate retirement unavailable for secret step", err)
		}
		if fault == "retire-now-secret-disable" {
			return checkRotationSecretDisableController(t, session, owner, approval, "grace-schedule-secret-disable")
		}
		return true
	}
	if len(j.records) != 4 || receipt.Schema != "" || !s.closed {
		t.Fatal("uncertain retirement claimed success")
	}
	if _, err := session.RetireNow(context.Background(), owner, approval, signed); err == nil || peer.calls.Load() != before+1 {
		t.Fatal("uncertain retirement retried")
	}
	return false
}

// Native database execution is substituted. The surrounding test uses real
// original history, signed SSH framing, current ownership and controller files.
func rotationImmediateHostResult(t *testing.T, h *ApplicationHistory, command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest, evidence hostoperation.ApplicationRotationRetirementEvidence, report hostoperation.ApplicationRotationHandoverObservation, invalid bool) []byte {
	t.Helper()
	prefix := "application-rotation-" + request.Review.OperationID + "-retire-now"
	for _, slot := range []string{"intent", "dispatch"} {
		raw, err := os.ReadFile(filepath.Join(h.source.directory.Path(), prefix+"."+slot+".json"))
		if err != nil || !json.Valid(raw) {
			t.Error("missing durable immediate dispatch", slot, err)
			return []byte("null")
		}
	}
	access, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil || report.Second == nil {
		t.Error("retirement fixture inputs", err)
		return []byte("null")
	}
	d := hostmongo.ApplicationRotationRetirement{OperationID: request.Review.OperationID, Mode: "lock-now", AllowIdle: request.Review.Lifecycle.AllowIdle}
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
	now := time.Now().UTC()
	d.OldBefore.ObservedAt, d.NewBefore.ObservedAt = now, now
	desiredRaw, _ := json.Marshal(d)
	c := h.grant.Configuration()
	connections := hostmongo.ApplicationConnections{ReplicaSet: c.ReplicaSet, Node: c.MemberDNS, User: d.Old.Name, AuthDB: "admin", StartedAt: now, ObservedAt: now}
	intent := hostmongo.ApplicationRotationRetirementIntent{OperationID: d.OperationID, ConfigurationSHA256: backupHash(desiredRaw), ReplicaSet: c.ReplicaSet, MemberDNS: c.MemberDNS, Mode: d.Mode, LockAfter: now.Truncate(time.Millisecond), Old: d.OldBefore, New: d.NewBefore, OldConnections: connections, NewConnections: connections, StartedAt: now, AdministrativeBoundary: hostmongo.ApplicationAdministrativeBoundary{Schema: "HostApplicationAdministrativeBoundaryV1", OperationID: request.Review.ApplyOperationID, ReplicaSet: c.ReplicaSet, Node: c.MemberDNS, InventorySHA256: strings.Repeat("a", 64), ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}}
	intent.NewConnections.User, intent.NewConnections.Active = d.New.Name, 1
	retired := hostmongo.ApplicationRotationRetired{Intent: intent, Old: intent.Old, New: intent.New, PostWrite: rotationPostWriteFixture(intent, now)}
	retired.Old.State = "authorizationLocked"
	retired.Old.DocumentSHA256 = backupHash([]byte("synthetic locked old metadata"))
	if invalid {
		retired.Old.UserID = retired.New.UserID
	}
	evidenceRaw, _ := json.Marshal(evidence)
	receipt := hostoperation.ApplicationRotationRetirementResult{Schema: "HostApplicationRotationRetirementReceiptV2", RequestSHA256: command.RequestSHA256, AuthorizationSHA256: h.grant.SHA256(), EvidenceSHA256: backupHash(evidenceRaw), HandoverSHA256: report.SHA256(), Desired: d, Retired: retired, IntentSHA256: backupHash([]byte("synthetic native immediate intent")), StartedAt: now, IntentRecordedAt: now, RecordedAt: now}
	recordRaw, _ := json.Marshal(struct {
		Schema       string                               `json:"schema"`
		IntentSHA256 string                               `json:"intentSHA256"`
		Retired      hostmongo.ApplicationRotationRetired `json:"retired"`
		RecordedAt   time.Time                            `json:"recordedAt"`
	}{"HostApplicationRotationRetiredV2", receipt.IntentSHA256, retired, now})
	receipt.RetiredSHA256 = backupHash(recordRaw)
	raw, _ := json.Marshal(receipt)
	return raw
}

func TestApplicationRotationRetiringJournalRejectsAdoptionAndTampering(t *testing.T) {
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
			fresh := func() *applicationRotationRetiringJournal {
				return &applicationRotationRetiringJournal{deploymentWriteJournalFiles: &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "application-rotation-op-aaaaaaaaaaaaaaaa-retire-now", records: map[string]deploymentLockJournalFile{}}}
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

func TestApplicationRetireNowRequiresControllerCustody(t *testing.T) {
	for _, h := range []*ApplicationRotationHost{nil, {}} {
		if _, err := h.RetireNow(context.Background(), nil, control.DeploymentApproval{}, nil); err == nil {
			t.Fatal("missing retirement custody accepted")
		}
	}
}

func rotationPostWriteFixture(i hostmongo.ApplicationRotationRetirementIntent, at time.Time) hostmongo.ApplicationRotationPostWrite {
	old, next := i.OldConnections, i.NewConnections
	old.StartedAt, old.ObservedAt = at, at
	next.StartedAt, next.ObservedAt = at, at
	return hostmongo.ApplicationRotationPostWrite{OldConnections: old, NewConnections: next, Primary: hostmongo.PrimarySnapshot{ReplicaSet: i.ReplicaSet, Node: i.MemberDNS + ":27017", ClusterTime: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 2}, ObservedAt: at}}
}
