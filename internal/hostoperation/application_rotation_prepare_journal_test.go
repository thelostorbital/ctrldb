// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// These are filesystem tests, not a way to manufacture native authority.
func TestApplicationRotationPreparationJournalIsCreateOnlyAndPinned(t *testing.T) {
	for _, fault := range []string{"none", "changed", "replaced", "missing", "mode", "symlink", "unknown", "partial", "replay", "gap", "secret"} {
		t.Run(fault, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			}()
			if err := (*rotationPreparationState)(nil).check(root); err != nil {
				t.Fatal(err)
			}
			p := &rotationPreparationState{}
			if p.write(root, 1, map[string]string{"stage": "later"}) == nil {
				t.Fatal("out of order stage accepted")
			}
			if fault == "secret" {
				secret, err := host.NewDatabasePassword()
				if err != nil {
					t.Fatal(err)
				}
				if p.write(root, 0, secret) == nil {
					t.Fatal("credential persisted")
				}
				if _, err := root.Lstat(rotationPreparationNames[0]); !os.IsNotExist(err) {
					t.Fatal("failed encoding created intent")
				}
				return
			}
			if fault == "partial" {
				if root.WriteFile(rotationPreparationNames[0], []byte(`{"schema":`), 0600) != nil {
					t.Fatal("partial fixture")
				}
				if p.write(root, 0, map[string]string{"stage": "intent"}) == nil || (*rotationPreparationState)(nil).check(root) == nil {
					t.Fatal("partial intent replayed")
				}
				return
			}
			if p.write(root, 0, map[string]string{"stage": "intent"}) != nil {
				t.Fatal("intent")
			}
			before := bytes.Clone(p.files[0].data)
			if p.write(root, 0, map[string]string{"stage": "replacement"}) == nil {
				t.Fatal("intent overwritten")
			}
			if fault == "replay" {
				if (&rotationPreparationState{}).write(root, 0, map[string]string{"stage": "retry"}) == nil {
					t.Fatal("fresh handle replayed intent")
				}
			}
			for i := 1; i < len(rotationPreparationNames); i++ {
				if p.write(root, i, map[string]int{"stage": i}) != nil {
					t.Fatal("ordered stage", i)
				}
			}
			if (*rotationPreparationState)(nil).check(root) == nil {
				t.Fatal("completed local records became fresh authority")
			}
			switch fault {
			case "changed":
				err = root.WriteFile(rotationPreparationNames[0], []byte(`{}`), 0600)
			case "replaced":
				err = root.Rename(rotationPreparationNames[0], "saved.json")
				if err == nil {
					err = root.WriteFile(rotationPreparationNames[0], before, 0600)
				}
			case "missing":
				err = root.Remove(rotationPreparationNames[0])
			case "mode":
				err = root.Chmod(rotationPreparationNames[0], 0644)
			case "symlink":
				err = root.Rename(rotationPreparationNames[0], "saved.json")
				if err == nil {
					err = root.Symlink("saved.json", rotationPreparationNames[0])
				}
			case "unknown":
				err = root.WriteFile("application-rotation.foreign.json", []byte(`{}`), 0600)
			case "gap":
				p.files[1] = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			err = p.check(root)
			if fault == "none" || fault == "replay" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("changed journal accepted")
			}
		})
	}
}

func rotationPrepareIntentFixture(t *testing.T) (*rotationPrepareAuthority, hostmongo.ApplicationRotationPrepareIntent, time.Time) {
	t.Helper()
	_, proof, _, h, review := rotationReviewFixture(t)
	p := h.desired.Profiles()[0]
	pair := review.Observation.Pairs[0]
	a := hostmongo.ApplicationUser{Name: p.User, Role: p.Role, Databases: p.Databases, OperationID: pair.A.OperationID}
	b := hostmongo.ApplicationUser{Name: p.StandbyUser, Role: p.Role, Databases: p.Databases, OperationID: pair.B.OperationID}
	desired := hostmongo.ApplicationRotationPreparation{OperationID: review.OperationID, Users: []hostmongo.ApplicationUser{a, b}, Active: a, Standby: b, ActiveBefore: pair.A, StandbyBefore: pair.B}
	raw, err := json.Marshal(desired)
	if err != nil {
		t.Fatal(err)
	}
	now := review.CreatedAt.Add(time.Millisecond)
	state := &rotationPreparationState{started: review.CreatedAt, desired: desired, configurationSHA256: maintenanceDigest(raw), credentialSHA256: strings.Repeat("f", 64)}
	id := hostmongo.Identity{ReplicaSet: proof.Configuration().ReplicaSet, MemberDNS: proof.Configuration().MemberDNS}
	authority := &rotationPrepareAuthority{state: state, database: &enrolledDatabase{proof: proof, id: id}}
	boundary := hostmongo.ApplicationAdministrativeBoundary{Schema: "HostApplicationAdministrativeBoundaryV1", OperationID: proof.grant.OperationID, ReplicaSet: id.ReplicaSet, Node: id.MemberDNS, InventorySHA256: strings.Repeat("a", 64), ObservedAt: review.CreatedAt, ValidUntil: review.CreatedAt.Add(30 * time.Second)}
	intent := hostmongo.ApplicationRotationPrepareIntent{OperationID: review.OperationID, ConfigurationSHA256: state.configurationSHA256, ReplicaSet: id.ReplicaSet, MemberDNS: id.MemberDNS, Active: pair.A, Standby: pair.B, CredentialSHA256: state.credentialSHA256, StartedAt: now, AdministrativeBoundary: boundary}
	return authority, intent, now
}

func TestApplicationRotationPreparationIntentBindsExactNativeInputs(t *testing.T) {
	authority, base, now := rotationPrepareIntentFixture(t)
	for _, fault := range []string{"none", "operation", "configuration", "credential", "replica", "node", "active", "standby", "active-zone", "standby-zone", "future", "boundary-owner", "boundary-schema", "boundary-node", "boundary-hash", "boundary-stale", "boundary-long", "boundary-before-session"} {
		t.Run(fault, func(t *testing.T) {
			i := base
			switch fault {
			case "operation":
				i.OperationID = "op-ffffffffffffffff"
			case "configuration":
				i.ConfigurationSHA256 = strings.Repeat("e", 64)
			case "credential":
				i.CredentialSHA256 = strings.Repeat("e", 64)
			case "replica":
				i.ReplicaSet = "other"
			case "node":
				i.MemberDNS = "other.internal"
			case "active":
				i.Active.UserID = strings.Repeat("e", 32)
			case "standby":
				i.Standby.DocumentSHA256 = strings.Repeat("e", 64)
			case "active-zone":
				i.Active.ObservedAt = i.Active.ObservedAt.In(time.FixedZone("offset", 3600))
			case "standby-zone":
				i.Standby.ObservedAt = i.Standby.ObservedAt.In(time.FixedZone("offset", 3600))
			case "future":
				i.StartedAt = now.Add(time.Second)
			case "boundary-owner":
				i.AdministrativeBoundary.OperationID = "op-ffffffffffffffff"
			case "boundary-schema":
				i.AdministrativeBoundary.Schema = "future"
			case "boundary-node":
				i.AdministrativeBoundary.Node = "foreign.internal"
			case "boundary-hash":
				i.AdministrativeBoundary.InventorySHA256 = strings.Repeat("0", 64)
			case "boundary-stale":
				i.AdministrativeBoundary.ValidUntil = now
			case "boundary-long":
				i.AdministrativeBoundary.ValidUntil = i.AdministrativeBoundary.ObservedAt.Add(time.Minute)
			case "boundary-before-session":
				i.AdministrativeBoundary.ObservedAt = authority.state.started.Add(-time.Nanosecond)
			}
			if authority.matchesIntent(i, now) != (fault == "none") {
				t.Fatal("intent binding", fault)
			}
		})
	}
}

func TestApplicationRotationPreparationMissingNativeAuthorityCannotWrite(t *testing.T) {
	authority, intent, _ := rotationPrepareIntentFixture(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &ApplicationRotationCustody{root: root, ctx: ctx, cancel: cancel, preparation: authority.state}
	authority.session = s
	secret, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	authority.state.credential = secret
	if authority.BeforeApplicationRotationPrepare(ctx, intent) == nil {
		t.Fatal("missing native authority recorded intent")
	}
	if authority.RevalidateApplicationRotationPrepare(ctx, intent) == nil {
		t.Fatal("missing native authority revalidated")
	}
	if authority.RecordApplicationRotationPrepared(ctx, hostmongo.ApplicationRotationPrepared{Intent: intent}) == nil {
		t.Fatal("missing native authority recorded effect")
	}
	if _, err := s.prepareStandby(ctx); err == nil || !s.failed || len(authority.state.credential.CopyBytes()) != 0 {
		t.Fatal("failed preparation retained credential or revived")
	}
	if (*rotationPreparationState)(nil).check(root) != nil {
		t.Fatal("rejection wrote a journal")
	}
}

func TestApplicationRotationPreparedAndCredentialProofBindings(t *testing.T) {
	a, i, now := rotationPrepareIntentFixture(t)
	prepared := hostmongo.ApplicationRotationPrepared{Intent: i, Standby: i.Standby}
	prepared.Standby.State = "active"
	prepared.Standby.ObservedAt = now
	if !rotationPreparedMatches(prepared, a.state.desired, now) {
		t.Fatal("prepared fixture")
	}
	prepared.Standby.UserID = strings.Repeat("f", 32)
	if rotationPreparedMatches(prepared, a.state.desired, now) {
		t.Fatal("replaced user accepted")
	}
	u := a.state.desired.Standby
	intent := rotationCredentialIntentRecord{User: u.Name, Address: "10.0.0.4", RecordedAt: now}
	base := hostmongo.ApplicationAccessProof{User: u.Name, Address: intent.Address, Database: u.Databases[0], Authenticated: true, WriteReadVerified: u.Role == "readWrite", WrongPasswordRefused: true, AdminReadRefused: true, ObservedAt: now}
	for _, fault := range []string{"none", "user", "address", "database", "authentication", "write", "wrong-password", "admin-read", "stale", "future"} {
		p := base
		switch fault {
		case "user":
			p.User = "foreign-b"
		case "address":
			p.Address = "10.0.0.5"
		case "database":
			p.Database = "other"
		case "authentication":
			p.Authenticated = false
		case "write":
			p.WriteReadVerified = !p.WriteReadVerified
		case "wrong-password":
			p.WrongPasswordRefused = false
		case "admin-read":
			p.AdminReadRefused = false
		case "stale":
			p.ObservedAt = now.Add(-time.Second)
		case "future":
			p.ObservedAt = now.Add(time.Second)
		}
		if rotationCredentialProofMatches(p, intent, u, now) != (fault == "none") {
			t.Fatal("credential proof binding", fault)
		}
	}
}
