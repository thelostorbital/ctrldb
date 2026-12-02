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

func TestApplicationGraceWorkerDirectoriesRequireExactPrivatePaths(t *testing.T) {
	for _, fault := range []string{"none", "missing", "public", "symlink", "unknown", "replaced"} {
		t.Run(fault, func(t *testing.T) {
			root, _, _ := graceHistoryFixture(t)
			if root.Mkdir(graceWorkerDirectory, 0700) != nil {
				t.Fatal("parent")
			}
			for _, child := range []string{"connections", "dispatches"} {
				if root.Mkdir(graceWorkerDirectory+"/"+child, 0700) != nil {
					t.Fatal("child")
				}
			}
			var err error
			switch fault {
			case "missing":
				err = root.Remove(graceWorkerDirectory + "/connections")
			case "public":
				err = root.Chmod(graceWorkerDirectory+"/connections", 0755)
			case "symlink":
				err = root.Rename(graceWorkerDirectory+"/connections", graceWorkerDirectory+"/saved")
				if err == nil {
					err = root.Symlink("saved", graceWorkerDirectory+"/connections")
				}
			case "unknown":
				err = root.WriteFile(graceWorkerDirectory+"/foreign", []byte(`{}`), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			d, err := openGraceWorkerDirectories(root)
			if fault != "none" && fault != "replaced" {
				if err == nil {
					d.close()
					t.Fatal("unsafe directory accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer d.close()
			if fault == "replaced" {
				if root.Rename(graceWorkerDirectory+"/connections", graceWorkerDirectory+"/saved") != nil || root.Mkdir(graceWorkerDirectory+"/connections", 0700) != nil {
					t.Fatal("replacement")
				}
				if d.check(root) == nil {
					t.Fatal("replaced directory accepted")
				}
			} else if d.check(root) != nil {
				t.Fatal("private paths refused")
			}
		})
	}
}

func TestApplicationGraceWorkerCannotMutateWithoutNativeCustody(t *testing.T) {
	root, _, at := graceHistoryFixture(t)
	for _, ctx := range []context.Context{nil, context.Background()} {
		for _, a := range []*nativeGraceAuthority{nil, {}} {
			if a.ObserveApplicationGraceConnections(ctx, hostmongo.ApplicationConnections{}) == nil || a.BeforeApplicationGraceReap(ctx, hostmongo.ApplicationGraceReapIntent{}) == nil || a.RevalidateApplicationGraceReap(ctx, hostmongo.ApplicationGraceReapIntent{}) == nil || a.RecordApplicationGraceReaped(ctx, hostmongo.ApplicationGraceReaped{}) == nil {
				t.Fatal("missing custody accepted")
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []context.Context{nil, ctx} {
		if result, err := RunEnrolledApplicationGrace(c, root, nil, "", ""); err == nil || result.Status != "" {
			t.Fatal("cancelled run admitted")
		}
	}
	if _, err := RunEnrolledApplicationGrace(context.Background(), nil, nil, "", ""); err == nil {
		t.Fatal("missing root admitted")
	}
	for _, name := range []string{graceWorkerDirectory, graceDispatchName(1, "dispatch"), graceScheduleNames[0]} {
		if _, err := root.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("refusal wrote state", at, name, err)
		}
	}
}

func graceNativeIntentFixture(t *testing.T) (*nativeGraceAuthority, hostmongo.ApplicationGraceReapIntent, time.Time) {
	t.Helper()
	root, pin, record, history, storage, at := graceScheduleFixture(t)
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	s, err := verifyApplicationGraceSchedule(root, pin, raw, record.Retirement.AuthorizationSHA256, history, storage, at.Add(25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_, proof, _, _, _ := rotationReviewFixture(t)
	now := at.Add(25 * time.Hour)
	old, next := s.intent.Old, s.intent.New
	old.DocumentSHA256 = strings.Repeat("5", 64)
	old.ObservedAt = now
	next.ObservedAt = now
	desired := hostmongo.ApplicationGraceReap{Users: s.desired.Users, Old: hostmongo.ApplicationRetirementUser{User: s.desired.Old, RotationOperationID: s.intent.OperationID, LockAfter: s.intent.LockAfter}, New: s.desired.New, OldBefore: old, NewBefore: next}
	raw, err = json.Marshal(desired)
	if err != nil {
		t.Fatal(err)
	}
	c := hostmongo.ApplicationConnections{ReplicaSet: s.intent.ReplicaSet, Node: s.intent.MemberDNS, User: old.User, AuthDB: "admin", StartedAt: now, ObservedAt: now}
	b := hostmongo.ApplicationAdministrativeBoundary{Schema: "HostApplicationAdministrativeBoundaryV1", OperationID: proof.grant.OperationID, ReplicaSet: c.ReplicaSet, Node: c.Node, InventorySHA256: strings.Repeat("a", 64), ObservedAt: now, ValidUntil: now.Add(30 * time.Second)}
	i := hostmongo.ApplicationGraceReapIntent{ConfigurationSHA256: maintenanceDigest(raw), ReplicaSet: c.ReplicaSet, MemberDNS: c.Node, RotationOperationID: s.intent.OperationID, LockAfter: s.intent.LockAfter, Old: old, New: next, OldConnections: c, AdministrativeBoundary: b, StartedAt: now}
	a := &nativeGraceAuthority{database: &enrolledDatabase{proof: proof, id: hostmongo.Identity{ReplicaSet: c.ReplicaSet, MemberDNS: c.Node}}, schedule: &applicationGraceScheduledHistory{schedule: s, result: applicationGraceScheduledRecord{Scheduled: hostmongo.ApplicationRotationRetired{Old: old}}}, started: now.Add(-time.Second), desired: desired}
	return a, i, now
}
func TestApplicationGraceWorkerIntentBindsLiveAndScheduledState(t *testing.T) {
	a, base, now := graceNativeIntentFixture(t)
	for _, fault := range []string{"none", "config", "operation", "deadline", "uuid", "new-uuid", "old-active", "old-idle", "foreign-node", "boundary-expired", "boundary-owner", "boundary-hash", "user-zone", "future-user", "old-sample", "future-intent"} {
		t.Run(fault, func(t *testing.T) {
			i := base
			switch fault {
			case "config":
				i.ConfigurationSHA256 = strings.Repeat("e", 64)
			case "operation":
				i.RotationOperationID = "op-ffffffffffffffff"
			case "deadline":
				i.LockAfter = i.LockAfter.Add(time.Hour)
			case "uuid":
				i.Old.UserID = strings.Repeat("e", 32)
			case "new-uuid":
				i.New.UserID = strings.Repeat("e", 32)
			case "old-active":
				i.OldConnections.Active = 1
			case "old-idle":
				i.OldConnections.Idle = 1
			case "foreign-node":
				i.OldConnections.Node = "foreign.internal"
			case "boundary-expired":
				i.AdministrativeBoundary.ValidUntil = now
			case "boundary-owner":
				i.AdministrativeBoundary.OperationID = "other"
			case "boundary-hash":
				i.AdministrativeBoundary.InventorySHA256 = strings.Repeat("0", 64)
			case "user-zone":
				i.Old.ObservedAt = i.Old.ObservedAt.In(time.FixedZone("offset", 3600))
			case "future-user":
				i.New.ObservedAt = now.Add(time.Nanosecond)
			case "old-sample":
				i.OldConnections.StartedAt = a.started.Add(-time.Nanosecond)
			case "future-intent":
				i.StartedAt = now.Add(time.Nanosecond)
			}
			if a.matches(i, now) != (fault == "none") {
				t.Fatal("intent binding", fault)
			}
		})
	}
}
func TestApplicationGraceWorkerNoScheduleRequiresWholeNamespaceAbsent(t *testing.T) {
	root, _, _ := graceHistoryFixture(t)
	if !graceScheduleAbsent(root) {
		t.Fatal("empty root")
	}
	if root.WriteFile("application-grace.schedule-foreign.json", []byte(`{}`), 0600) != nil {
		t.Fatal("foreign")
	}
	if graceScheduleAbsent(root) {
		t.Fatal("unknown schedule hidden")
	}
}

func TestApplicationGraceWorkerPreparationIsCreateOnly(t *testing.T) {
	for _, fault := range []string{"none", "directory", "file", "symlink", "partial"} {
		t.Run(fault, func(t *testing.T) {
			root, _, _ := graceHistoryFixture(t)
			var setupErr error
			switch fault {
			case "directory", "partial":
				setupErr = root.Mkdir(graceWorkerDirectory, 0700)
				if setupErr == nil && fault == "partial" {
					setupErr = root.Mkdir(graceWorkerDirectory+"/connections", 0700)
				}
			case "file":
				setupErr = root.WriteFile(graceWorkerDirectory, []byte("preserve"), 0600)
			case "symlink":
				setupErr = root.Symlink("missing", graceWorkerDirectory)
			}
			if setupErr != nil {
				t.Fatal(setupErr)
			}
			err := prepareGraceWorkerDirectories(root)
			if fault != "none" {
				if err == nil {
					t.Fatal("adopted existing worker state")
				}
				if fault == "directory" || fault == "partial" {
					if _, err := root.Lstat(graceWorkerDirectory + "/dispatches"); !os.IsNotExist(err) {
						t.Fatal("repaired partial state")
					}
				}
				if fault == "file" {
					raw, err := root.ReadFile(graceWorkerDirectory)
					if err != nil || string(raw) != "preserve" {
						t.Fatal("overwrote existing state")
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			d, err := openGraceWorkerDirectories(root)
			if err != nil {
				t.Fatal(err)
			}
			defer d.close()
			if prepareGraceWorkerDirectories(root) == nil || d.check(root) != nil {
				t.Fatal("second preparation changed existing tree")
			}
		})
	}
	if prepareGraceWorkerDirectories(nil) == nil {
		t.Fatal("nil root accepted")
	}
}
