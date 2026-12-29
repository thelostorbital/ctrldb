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

func TestApplicationRotationPreparationResultMatchesOriginal(t *testing.T) {
	root, proof, _, history, review := rotationReviewFixture(t)
	wire := rotationRequestFixture(t, review)
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, wire), wire.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := rotationPreparationTargets(history, review)
	if err != nil {
		t.Fatal(err)
	}
	at := wire.IssuedAt.Add(time.Millisecond)
	desired.ActiveBefore.ObservedAt, desired.StandbyBefore.ObservedAt = at, at
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	c := proof.Configuration()
	intent := hostmongo.ApplicationRotationPrepareIntent{
		OperationID: review.OperationID, ConfigurationSHA256: maintenanceDigest(marshal(desired)), CredentialSHA256: strings.Repeat("f", 64),
		ReplicaSet: c.ReplicaSet, MemberDNS: c.MemberDNS, Active: desired.ActiveBefore, Standby: desired.StandbyBefore, StartedAt: at,
		AdministrativeBoundary: hostmongo.ApplicationAdministrativeBoundary{Schema: "HostApplicationAdministrativeBoundaryV1", OperationID: proof.grant.OperationID, ReplicaSet: c.ReplicaSet, Node: c.MemberDNS, InventorySHA256: strings.Repeat("a", 64), ObservedAt: at, ValidUntil: at.Add(30 * time.Second)},
	}
	result := ApplicationRotationPreparationResult{
		Schema: "HostApplicationRotationPreparationResultV1", RequestSHA256: request.SHA256(), Desired: desired,
		Prepared:     hostmongo.ApplicationRotationPrepared{Intent: intent, Standby: intent.Standby},
		Proof:        hostmongo.ApplicationAccessProof{User: desired.Standby.Name, Address: c.PrivateAddress, Database: desired.Standby.Databases[0], Authenticated: true, WriteReadVerified: desired.Standby.Role == "readWrite", AdminReadRefused: true, WrongPasswordRefused: true, ObservedAt: at},
		IntentSHA256: strings.Repeat("c", 64), IntentRecordedAt: at, PreparedRecordedAt: at, CredentialIntentRecordedAt: at, RecordedAt: at,
	}
	result.Prepared.Standby.State = "active"
	result.Prepared.Standby.DocumentSHA256 = strings.Repeat("b", 64)
	rehash := func(r *ApplicationRotationPreparationResult) {
		r.Prepared.Intent.ConfigurationSHA256 = maintenanceDigest(marshal(r.Desired))
		r.PreparedSHA256 = maintenanceDigest(marshal(rotationPreparedRecord{"HostApplicationRotationPreparedV1", r.IntentSHA256, r.Prepared, r.PreparedRecordedAt}))
		r.CredentialIntentSHA256 = maintenanceDigest(marshal(rotationCredentialIntentRecord{"HostApplicationRotationCredentialIntentV1", r.PreparedSHA256, r.Desired.Standby.Name, c.PrivateAddress, r.Prepared.Intent.CredentialSHA256, r.CredentialIntentRecordedAt}))
		r.CredentialResultSHA256 = maintenanceDigest(marshal(rotationCredentialResultRecord{"HostApplicationRotationCredentialResultV1", r.CredentialIntentSHA256, r.Proof, r.RecordedAt}))
	}
	// Bridge the pinned journal assembler and the independent verifier. This
	// manufactures test evidence only, never native mutation authority.
	state := &rotationPreparationState{started: at, requestSHA256: request.SHA256(), desired: desired, configurationSHA256: intent.ConfigurationSHA256, credentialSHA256: intent.CredentialSHA256, intent: &intent, prepared: &result.Prepared}
	first := rotationPrepareIntentRecord{Schema: "HostApplicationRotationPrepareIntentV2", Request: wire, Desired: desired, Intent: intent, RecordedAt: at}
	if err := state.write(root, 0, first); err != nil {
		t.Fatal(err)
	}
	result.IntentSHA256 = maintenanceDigest(state.files[0].data)
	rehash(&result)
	for index, record := range []any{
		rotationPreparedRecord{"HostApplicationRotationPreparedV1", result.IntentSHA256, result.Prepared, at},
		rotationCredentialIntentRecord{"HostApplicationRotationCredentialIntentV1", result.PreparedSHA256, desired.Standby.Name, c.PrivateAddress, intent.CredentialSHA256, at},
		rotationCredentialResultRecord{"HostApplicationRotationCredentialResultV1", result.CredentialIntentSHA256, result.Proof, at},
	} {
		if err := state.write(root, index+1, record); err != nil {
			t.Fatal(err)
		}
	}
	assembled, err := state.completedResult(root, request, c.PrivateAddress, at)
	if err != nil || string(marshal(assembled)) != string(marshal(result)) || !assembled.MatchesOriginal(request, proof, history.desired, history.receipt, at, at, at) {
		t.Fatal("durable assembly does not match original history", err)
	}
	raw := marshal(result)
	for _, fault := range []string{"none", "advanced", "schema", "request", "original", "inventory", "role", "database", "operation", "active-uuid", "standby-uuid", "active-state", "standby-state", "active-owner", "intent-active", "intent-standby", "node", "replica", "boundary-owner", "boundary-node", "boundary-schema", "boundary-hash", "boundary-before-command", "boundary-long", "boundary-expired", "desired-before-command", "intent-observation-before-desired", "intent-future", "record-before-intent", "prepared-before-record", "proof-before-intent", "record-before-proof", "future-completion", "expired", "timezone", "zero-start", "prepared-user", "prepared-uuid", "prepared-owner", "prepared-state", "prepared-hash", "proof-user", "proof-address", "proof-database", "proof-auth", "proof-admin", "proof-password", "proof-write", "credential-zero", "intent-zero", "configuration-digest", "prepared-digest", "credential-intent-digest", "credential-result-digest"} {
		t.Run(fault, func(t *testing.T) {
			var r ApplicationRotationPreparationResult
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("clone")
			}
			var original AccessReceipt
			if json.Unmarshal(marshal(history.receipt), &original) != nil {
				t.Fatal("clone original")
			}
			started, completed, now := at, at, at
			i := &r.Prepared.Intent
			switch fault {
			case "advanced":
				r.Desired.ActiveBefore.ObservedAt = at.Add(time.Millisecond)
				r.Desired.StandbyBefore.ObservedAt = at.Add(time.Millisecond)
				i.Active.ObservedAt = at.Add(2 * time.Millisecond)
				i.Standby.ObservedAt = at.Add(2 * time.Millisecond)
				i.AdministrativeBoundary.ObservedAt = at.Add(time.Millisecond)
				i.StartedAt = at.Add(3 * time.Millisecond)
				r.IntentRecordedAt = at.Add(4 * time.Millisecond)
				r.Prepared.Standby.ObservedAt = at.Add(5 * time.Millisecond)
				r.PreparedRecordedAt = at.Add(6 * time.Millisecond)
				r.CredentialIntentRecordedAt = at.Add(7 * time.Millisecond)
				r.Proof.ObservedAt = at.Add(8 * time.Millisecond)
				r.RecordedAt = at.Add(9 * time.Millisecond)
				completed, now = at.Add(10*time.Millisecond), at.Add(11*time.Millisecond)
			case "schema":
				r.Schema = "future"
			case "request":
				r.RequestSHA256 = strings.Repeat("e", 64)
			case "original":
				original.Profiles[0].Identity.UserID = strings.Repeat("e", 32)
			case "inventory":
				r.Desired.Users = r.Desired.Users[1:]
			case "role":
				r.Desired.Standby.Role = "root"
			case "database":
				r.Desired.Active.Databases = []string{"foreign"}
			case "operation":
				r.Desired.OperationID = "op-bbbbbbbbbbbbbbbb"
			case "active-uuid":
				r.Desired.ActiveBefore.UserID = strings.Repeat("e", 32)
			case "standby-uuid":
				r.Desired.StandbyBefore.UserID = strings.Repeat("e", 32)
			case "active-state":
				r.Desired.ActiveBefore.State = "authorizationLocked"
			case "standby-state":
				r.Desired.StandbyBefore.State = "active"
			case "active-owner":
				r.Desired.ActiveBefore.OperationID = "op-bbbbbbbbbbbbbbbb"
			case "intent-active":
				i.Active.DocumentSHA256 = strings.Repeat("e", 64)
			case "intent-standby":
				i.Standby.UserID = strings.Repeat("e", 32)
			case "node":
				i.MemberDNS = "foreign.invalid"
			case "replica":
				i.ReplicaSet = "foreign"
			case "boundary-owner":
				i.AdministrativeBoundary.OperationID = "op-bbbbbbbbbbbbbbbb"
			case "boundary-node":
				i.AdministrativeBoundary.Node = "foreign.invalid"
			case "boundary-schema":
				i.AdministrativeBoundary.Schema = "future"
			case "boundary-hash":
				i.AdministrativeBoundary.InventorySHA256 = strings.Repeat("0", 64)
			case "boundary-before-command":
				i.AdministrativeBoundary.ObservedAt = at.Add(-time.Nanosecond)
			case "boundary-long":
				i.AdministrativeBoundary.ValidUntil = at.Add(time.Minute)
			case "boundary-expired":
				i.AdministrativeBoundary.ValidUntil = at
			case "desired-before-command":
				r.Desired.ActiveBefore.ObservedAt = at.Add(-time.Nanosecond)
			case "intent-observation-before-desired":
				i.Standby.ObservedAt = at.Add(-time.Nanosecond)
			case "intent-future":
				i.StartedAt = at.Add(time.Second)
			case "record-before-intent":
				r.IntentRecordedAt = at.Add(-time.Nanosecond)
			case "prepared-before-record":
				r.Prepared.Standby.ObservedAt = at.Add(-time.Nanosecond)
			case "proof-before-intent":
				r.Proof.ObservedAt = at.Add(-time.Nanosecond)
			case "record-before-proof":
				r.RecordedAt = at.Add(-time.Nanosecond)
			case "future-completion":
				completed = at.Add(time.Second)
			case "expired":
				now = wire.ValidUntil
			case "timezone":
				r.RecordedAt = at.In(time.FixedZone("offset", 3600))
			case "zero-start":
				started = time.Time{}
			case "prepared-user":
				r.Prepared.Standby.User = "foreign"
			case "prepared-uuid":
				r.Prepared.Standby.UserID = strings.Repeat("e", 32)
			case "prepared-owner":
				r.Prepared.Standby.OperationID = "op-bbbbbbbbbbbbbbbb"
			case "prepared-state":
				r.Prepared.Standby.State = "authorizationLocked"
			case "prepared-hash":
				r.Prepared.Standby.DocumentSHA256 = strings.Repeat("0", 64)
			case "proof-user":
				r.Proof.User = "foreign"
			case "proof-address":
				r.Proof.Address = "10.0.0.99"
			case "proof-database":
				r.Proof.Database = "foreign"
			case "proof-auth":
				r.Proof.Authenticated = false
			case "proof-admin":
				r.Proof.AdminReadRefused = false
			case "proof-password":
				r.Proof.WrongPasswordRefused = false
			case "proof-write":
				r.Proof.WriteReadVerified = !r.Proof.WriteReadVerified
			case "credential-zero":
				i.CredentialSHA256 = strings.Repeat("0", 64)
			case "intent-zero":
				r.IntentSHA256 = strings.Repeat("0", 64)
			}
			// Recompute downstream hashes: semantic changes must fail independently of
			// digest integrity, including a forged but internally consistent receipt.
			rehash(&r)
			switch fault {
			case "configuration-digest":
				i.ConfigurationSHA256 = strings.Repeat("e", 64)
			case "prepared-digest":
				r.PreparedSHA256 = strings.Repeat("e", 64)
			case "credential-intent-digest":
				r.CredentialIntentSHA256 = strings.Repeat("e", 64)
			case "credential-result-digest":
				r.CredentialResultSHA256 = strings.Repeat("e", 64)
			}
			if r.MatchesOriginal(request, proof, history.desired, original, started, completed, now) != (fault == "none" || fault == "advanced") {
				t.Fatal("preparation receipt binding", fault)
			}
		})
	}
	if result.MatchesOriginal(request, nil, history.desired, history.receipt, at, at, at) {
		t.Fatal("missing provisioning authority accepted")
	}
}
