// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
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

type retirementReceiptFixture struct {
	root     *os.Root
	pin      string
	proof    *SignedBootAuthorization
	history  applicationAccessHistory
	request  ParsedApplicationRotationRequest
	recovery ApplicationRotationRecoveryObservation
	storage  host.PBMStorageConfiguration
	evidence ApplicationRotationRetirementEvidence
	handover ApplicationRotationHandoverObservation
	state    *rotationRetirementState
	result   ApplicationRotationRetirementResult
	at       time.Time
}

func retirementJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Construct evidence and pinned records only. This fixture does not acquire
// native mutation authority or claim a live database retirement.
func newRetirementReceiptFixture(t *testing.T) retirementReceiptFixture {
	t.Helper()
	root, proof, _, history, review := rotationReviewFixture(t)
	review.Schema = "ApplicationRotationReviewV2"
	review.Lifecycle = &ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 60, RetirementMode: "lock-now", HealthTimeoutSeconds: 30, HealthChecks: []ApplicationRotationHealthCheck{{Name: "app", URL: "https://app.example.invalid/health", Expect: 200}}}
	wire := rotationRequestFixture(t, review)
	request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, wire), wire.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	f := newApplicationRecoveryFixture(t)
	recovery, err := readApplicationRotationRecovery(context.Background(), f.desired, f.id, f.input.Completed, 10*time.Minute, f, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	recovery.Schema, recovery.OperationID, recovery.RequestSHA256, recovery.AuthorizationSHA256, recovery.AutomationSHA256 = "HostApplicationRotationRecoveryV1", review.OperationID, request.SHA256(), proof.SHA256(), strings.Repeat("a", 64)
	at := recovery.ObservedAt.Add(time.Millisecond)
	published := history.receipt.Profiles[0].Secret
	published.Version = strings.TrimSuffix(published.Version, "1") + "2"
	published.SHA256, published.AddedAt = strings.Repeat("e", 64), wire.IssuedAt
	users := review.Observation
	users.Pairs = append([]ApplicationPairObservation(nil), users.Pairs...)
	users.Pairs[0].B.State = "active"
	handover := ApplicationRotationHandoverObservation{Schema: "HostApplicationRotationHandoverObservationV1", Converged: true, ObservedAt: recovery.ObservedAt.Add(-time.Millisecond), Second: &ApplicationRotationPublicationObservation{RequestSHA256: request.SHA256(), PublicationSHA256: strings.Repeat("a", 64), PreviousVersion: history.receipt.Profiles[0].Secret, PublishedVersion: published, Users: users}}
	var config struct {
		Storage struct {
			GCS struct{ Bucket, Prefix string }
		}
	}
	if json.Unmarshal(f.desired.JSON(), &config) != nil {
		t.Fatal("storage")
	}
	end := PITRWindowEndByteVerification{Schema: "PITRWindowEndByteVerificationV1", InputSHA256: recovery.WindowEnd.SHA256(), Bucket: config.Storage.GCS.Bucket, BucketDescriptorSHA256: strings.Repeat("1", 64), BucketSettingsSHA256: strings.Repeat("2", 64), Object: config.Storage.GCS.Prefix + "/" + recovery.WindowEnd.Chunk.File, Generation: "123456", Metageneration: "1", Size: recovery.WindowEnd.Chunk.Size, DecodedSize: recovery.WindowEnd.Chunk.Size, CRC32C: "AAAAAA==", SHA256: strings.Repeat("3", 64), ObservedAt: at, VerifiedAt: at, ValidUntil: at.Add(time.Minute)}
	evidence := ApplicationRotationRetirementEvidence{Schema: "HostApplicationRotationRetirementEvidenceV1", RequestSHA256: request.SHA256(), RecoverySHA256: recovery.SHA256(), SecretStateSHA256: strings.Repeat("b", 64), SecretObservationSHA256: strings.Repeat("c", 64), SecretAccessSHA256: strings.Repeat("d", 64), HandoverSHA256: handover.SHA256(), PublicationSHA256: handover.Second.PublicationSHA256, PreviousVersion: handover.Second.PreviousVersion, PublishedVersion: published, SecretObservedAt: at, SecretValidUntil: at.Add(time.Minute), WindowEndBytes: end, IssuedAt: at, ValidUntil: at.Add(10 * time.Second)}
	desired, err := rotationRetirementTargets(history, request, handover)
	if err != nil {
		t.Fatal(err)
	}
	desired.OldBefore.ObservedAt, desired.NewBefore.ObservedAt = at, at
	c := proof.Configuration()
	connections := hostmongo.ApplicationConnections{ReplicaSet: c.ReplicaSet, Node: c.MemberDNS, User: desired.Old.Name, AuthDB: "admin", StartedAt: at, ObservedAt: at}
	intent := hostmongo.ApplicationRotationRetirementIntent{OperationID: review.OperationID, ConfigurationSHA256: maintenanceDigest(retirementJSON(t, desired)), ReplicaSet: c.ReplicaSet, MemberDNS: c.MemberDNS, Mode: "lock-now", LockAfter: at.Truncate(time.Millisecond), Old: desired.OldBefore, New: desired.NewBefore, OldConnections: connections, NewConnections: connections, StartedAt: at, AdministrativeBoundary: hostmongo.ApplicationAdministrativeBoundary{Schema: "HostApplicationAdministrativeBoundaryV1", OperationID: proof.grant.OperationID, ReplicaSet: c.ReplicaSet, Node: c.MemberDNS, InventorySHA256: strings.Repeat("a", 64), ObservedAt: at, ValidUntil: at.Add(30 * time.Second)}}
	intent.NewConnections.User, intent.NewConnections.Active = desired.New.Name, 1
	retired := hostmongo.ApplicationRotationRetired{Intent: intent, Old: intent.Old, New: intent.New, PostWrite: rotationPostWriteFixture(intent, at)}
	retired.Old.State, retired.Old.DocumentSHA256 = "authorizationLocked", strings.Repeat("f", 64)
	state := &rotationRetirementState{started: at, requestSHA256: request.SHA256(), desired: desired, configurationSHA256: intent.ConfigurationSHA256, intent: &intent, retired: &retired}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if root.WriteFile("controller-session.pub", public, 0600) != nil {
		t.Fatal("controller key")
	}
	requestRaw, evidenceRaw := retirementJSON(t, wire), retirementJSON(t, evidence)
	requestEnvelope := ApplicationRotationEnvelope{"HostApplicationRotationEnvelopeV1", requestRaw, ed25519.Sign(private, ApplicationRotationSigningBytes(requestRaw))}
	evidenceEnvelope := ApplicationRotationRetirementEvidenceEnvelope{"HostApplicationRotationRetirementEvidenceEnvelopeV1", evidenceRaw, ed25519.Sign(private, ApplicationRotationRetirementEvidenceSigningBytes(evidenceRaw))}
	record := rotationRetirementIntentRecord{"HostApplicationRotationRetirementIntentV1", "999", strings.Repeat("a", 64), retirementJSON(t, requestEnvelope), retirementJSON(t, evidenceEnvelope), proof.SHA256(), recovery, handover, desired, intent, at}
	if state.write(root, 0, record) != nil {
		t.Fatal("intent")
	}
	resultRecord := rotationRetiredRecord{"HostApplicationRotationRetiredV2", maintenanceDigest(state.files[0].data), retired, at}
	if state.write(root, 1, resultRecord) != nil {
		t.Fatal("retired")
	}
	result, err := state.completedRetirement(root, maintenanceDigest(public), request, evidence, handover, at)
	if err != nil {
		t.Fatal("assemble", err)
	}
	v := retirementReceiptFixture{root, maintenanceDigest(public), proof, history, request, recovery, f.desired, evidence, handover, state, result, at}
	if !v.matches(result, at, at, at) {
		t.Fatal("baseline receipt refused")
	}
	return v
}

func (f retirementReceiptFixture) matches(r ApplicationRotationRetirementResult, started, completed, now time.Time) bool {
	return r.MatchesOriginal(f.request, f.proof, f.history.desired, f.history.receipt, f.recovery, f.storage, f.evidence, f.handover, started, completed, now)
}

func TestApplicationRotationRetirementReceiptRejectsSemanticTampering(t *testing.T) {
	f := newRetirementReceiptFixture(t)
	raw := retirementJSON(t, f.result)
	faults := []string{"none", "old-schema", "post-missing", "post-old-active", "post-new-unused", "post-clock-missing", "post-clock-stale", "post-primary-foreign", "post-after-record", "advanced", "schema", "request", "authorization", "evidence", "handover", "inventory", "role", "database", "owner", "old-uuid", "new-uuid", "desired-state", "operation", "node", "replica", "mode", "grace", "idle-policy", "lock-after", "intent-old", "intent-new", "intent-zone", "old-active", "old-idle", "new-absent", "negative", "connection-node", "connection-user", "connection-db", "connection-before", "connection-after", "connection-zone", "boundary-owner", "boundary-node", "boundary-schema", "boundary-hash", "boundary-before", "boundary-long", "boundary-expired", "desired-before", "desired-after", "intent-before", "record-before-intent", "old-before-record", "new-before-old", "result-before-new", "future", "expired", "zero-start", "zone", "retired-user", "retired-uuid", "retired-owner", "retired-state", "retired-hash", "new-changed", "intent-hash", "result-hash", "configuration-hash"}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			var r ApplicationRotationRetirementResult
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("clone")
			}
			started, completed, now := f.at, f.at, f.at
			i := &r.Retired.Intent
			switch fault {
			case "advanced":
				r.Desired.OldBefore.ObservedAt = f.at.Add(time.Millisecond)
				r.Desired.NewBefore.ObservedAt = f.at.Add(time.Millisecond)
				i.Old.ObservedAt = f.at.Add(2 * time.Millisecond)
				i.New.ObservedAt = f.at.Add(2 * time.Millisecond)
				i.StartedAt = f.at.Add(3 * time.Millisecond)
				i.LockAfter = i.StartedAt.Truncate(time.Millisecond)
				r.IntentRecordedAt = f.at.Add(4 * time.Millisecond)
				r.Retired.Old.ObservedAt = f.at.Add(5 * time.Millisecond)
				r.Retired.New.ObservedAt = f.at.Add(6 * time.Millisecond)
				r.Retired.PostWrite = rotationPostWriteFixture(*i, f.at.Add(7*time.Millisecond))
				r.RecordedAt = f.at.Add(7 * time.Millisecond)
				completed = f.at.Add(8 * time.Millisecond)
				now = f.at.Add(9 * time.Millisecond)
			case "old-schema":
				r.Schema = "HostApplicationRotationRetirementReceiptV1"
			case "post-missing":
				r.Retired.PostWrite = hostmongo.ApplicationRotationPostWrite{}
			case "post-old-active":
				r.Retired.PostWrite.OldConnections.Active = 1
			case "post-new-unused":
				r.Retired.PostWrite.NewConnections.Active = 0
			case "post-clock-missing":
				r.Retired.PostWrite.Primary.ClusterTime.Seconds = 0
			case "post-clock-stale":
				r.Retired.PostWrite.Primary.ClusterTime.Seconds -= 31
			case "post-primary-foreign":
				r.Retired.PostWrite.Primary.Node = "foreign.internal:27017"
			case "post-after-record":
				r.Retired.PostWrite.Primary.ObservedAt = r.RecordedAt.Add(time.Nanosecond)
			case "schema":
				r.Schema = "foreign"
			case "request":
				r.RequestSHA256 = strings.Repeat("f", 64)
			case "authorization":
				r.AuthorizationSHA256 = strings.Repeat("f", 64)
			case "evidence":
				r.EvidenceSHA256 = strings.Repeat("f", 64)
			case "handover":
				r.HandoverSHA256 = strings.Repeat("f", 64)
			case "inventory":
				r.Desired.Users = r.Desired.Users[1:]
			case "role":
				r.Desired.New.Role = "root"
			case "database":
				r.Desired.New.Databases = []string{"admin"}
			case "owner":
				r.Desired.Old.OperationID = "op-ffffffffffffffff"
			case "old-uuid":
				r.Desired.OldBefore.UserID = strings.Repeat("f", 32)
			case "new-uuid":
				r.Desired.NewBefore.UserID = strings.Repeat("f", 32)
			case "desired-state":
				r.Desired.OldBefore.State = "authorizationLocked"
			case "operation":
				i.OperationID = "op-ffffffffffffffff"
			case "node":
				i.MemberDNS = "foreign.internal"
			case "replica":
				i.ReplicaSet = "foreign"
			case "mode":
				i.Mode = "after-grace"
			case "grace":
				r.Desired.GraceHours = 24
			case "idle-policy":
				r.Desired.AllowIdle = true
			case "lock-after":
				i.LockAfter = i.LockAfter.Add(time.Hour)
			case "intent-old":
				i.Old.DocumentSHA256 = strings.Repeat("e", 64)
			case "intent-new":
				i.New.UserID = strings.Repeat("e", 32)
			case "intent-zone":
				i.New.ObservedAt = i.New.ObservedAt.In(time.FixedZone("offset", 3600))
			case "old-active":
				i.OldConnections.Active = 1
			case "old-idle":
				i.OldConnections.Idle = 1
			case "new-absent":
				i.NewConnections.Active = 0
			case "negative":
				i.NewConnections.Idle = -1
			case "connection-node":
				i.NewConnections.Node = "foreign"
			case "connection-user":
				i.OldConnections.User = i.NewConnections.User
			case "connection-db":
				i.NewConnections.AuthDB = "other"
			case "connection-before":
				i.OldConnections.StartedAt = f.at.Add(-time.Nanosecond)
			case "connection-after":
				i.NewConnections.ObservedAt = f.at.Add(time.Nanosecond)
			case "connection-zone":
				i.NewConnections.ObservedAt = f.at.In(time.FixedZone("offset", 3600))
			case "boundary-owner":
				i.AdministrativeBoundary.OperationID = "op-ffffffffffffffff"
			case "boundary-node":
				i.AdministrativeBoundary.Node = "foreign"
			case "boundary-schema":
				i.AdministrativeBoundary.Schema = "foreign"
			case "boundary-hash":
				i.AdministrativeBoundary.InventorySHA256 = strings.Repeat("0", 64)
			case "boundary-before":
				i.AdministrativeBoundary.ObservedAt = f.at.Add(-time.Nanosecond)
			case "boundary-long":
				i.AdministrativeBoundary.ValidUntil = f.at.Add(time.Minute)
			case "boundary-expired":
				i.AdministrativeBoundary.ValidUntil = f.at
			case "desired-before":
				r.Desired.OldBefore.ObservedAt = f.at.Add(-time.Nanosecond)
			case "desired-after":
				r.Desired.NewBefore.ObservedAt = f.at.Add(time.Nanosecond)
			case "intent-before":
				i.StartedAt = f.at.Add(-time.Nanosecond)
			case "record-before-intent":
				r.IntentRecordedAt = f.at.Add(-time.Nanosecond)
			case "old-before-record":
				r.Retired.Old.ObservedAt = f.at.Add(-time.Nanosecond)
			case "new-before-old":
				r.Retired.New.ObservedAt = f.at.Add(-time.Nanosecond)
			case "result-before-new":
				r.RecordedAt = f.at.Add(-time.Nanosecond)
			case "future":
				completed = f.at.Add(time.Nanosecond)
			case "expired":
				now = f.evidence.ValidUntil
			case "zero-start":
				started = time.Time{}
			case "zone":
				r.RecordedAt = f.at.In(time.FixedZone("offset", 3600))
			case "retired-user":
				r.Retired.Old.User = "foreign"
			case "retired-uuid":
				r.Retired.Old.UserID = strings.Repeat("e", 32)
			case "retired-owner":
				r.Retired.Old.OperationID = "op-ffffffffffffffff"
			case "retired-state":
				r.Retired.Old.State = "active"
			case "retired-hash":
				r.Retired.Old.DocumentSHA256 = strings.Repeat("0", 64)
			case "new-changed":
				r.Retired.New.DocumentSHA256 = strings.Repeat("f", 64)
			case "intent-hash":
				r.IntentSHA256 = strings.Repeat("0", 64)
			}
			// Recompute public hashes even for semantic attacks: hashes alone must not
			// make changed inventory, users, connection counts or timestamps acceptable.
			i.ConfigurationSHA256 = maintenanceDigest(retirementJSON(t, r.Desired))
			if fault == "configuration-hash" {
				i.ConfigurationSHA256 = strings.Repeat("f", 64)
			}
			r.RetiredSHA256 = maintenanceDigest(retirementJSON(t, rotationRetiredRecord{"HostApplicationRotationRetiredV2", r.IntentSHA256, r.Retired, r.RecordedAt}))
			if fault == "result-hash" {
				r.RetiredSHA256 = strings.Repeat("f", 64)
			}
			if f.matches(r, started, completed, now) != (fault == "none" || fault == "advanced") {
				t.Fatal("receipt binding", fault)
			}
		})
	}
}

func TestApplicationRotationRetirementReceiptRequiresPinnedCustody(t *testing.T) {
	for _, fault := range []string{"none", "no-state", "no-intent", "no-retired", "missing-result", "changed-result", "replacement", "unknown-file", "changed-desired", "changed-request", "changed-evidence", "changed-handover", "changed-key", "wrong-pin", "expired"} {
		t.Run(fault, func(t *testing.T) {
			f := newRetirementReceiptFixture(t)
			state, at := f.state, f.at
			switch fault {
			case "no-state":
				state = nil
			case "no-intent":
				state.intent = nil
			case "no-retired":
				state.retired = nil
			case "missing-result":
				if f.root.Remove(rotationRetirementNames[1]) != nil {
					t.Fatal("remove")
				}
			case "changed-result":
				if f.root.WriteFile(rotationRetirementNames[1], []byte(`{}`), 0600) != nil {
					t.Fatal("change")
				}
			case "replacement":
				if f.root.Rename(rotationRetirementNames[1], "saved-result") != nil || f.root.WriteFile(rotationRetirementNames[1], state.files[1].data, 0600) != nil {
					t.Fatal("replace")
				}
			case "unknown-file":
				if f.root.WriteFile("application-retirement.foreign.json", []byte(`{}`), 0600) != nil {
					t.Fatal("unknown")
				}
			case "changed-desired":
				state.desired.New.Role = "root"
			case "changed-request":
				state.requestSHA256 = strings.Repeat("f", 64)
			case "changed-evidence":
				f.evidence.SecretAccessSHA256 = strings.Repeat("f", 64)
			case "changed-handover":
				f.handover.Converged = false
			case "changed-key":
				if f.root.WriteFile("controller-session.pub", make([]byte, 32), 0600) != nil {
					t.Fatal("key")
				}
			case "wrong-pin":
				f.pin = strings.Repeat("f", 64)
			case "expired":
				at = f.request.request.ValidUntil
			}
			result, err := state.completedRetirement(f.root, f.pin, f.request, f.evidence, f.handover, at)
			if (err == nil) != (fault == "none") {
				t.Fatal("custody binding", fault, err)
			}
			if err != nil && result.Schema != "" {
				t.Fatal("partial receipt escaped")
			}
			if fault == "none" {
				result.Desired.New.Databases[0] = "caller-change"
				again, err := state.completedRetirement(f.root, f.pin, f.request, f.evidence, f.handover, at)
				if err != nil || again.Desired.New.Databases[0] == "caller-change" {
					t.Fatal("receipt aliases native state")
				}
				if _, err := (&rotationRetirementState{}).completedRetirement(f.root, f.pin, f.request, f.evidence, f.handover, at); err == nil {
					t.Fatal("saved records reconstructed custody")
				}
			}
		})
	}
}

func TestApplicationRotationRetirementReceiptBindsIndependentInputs(t *testing.T) {
	f := newRetirementReceiptFixture(t)
	for _, fault := range []string{"none", "proof", "original", "recovery", "storage", "evidence", "handover", "request", "grace"} {
		t.Run(fault, func(t *testing.T) {
			v := f
			switch fault {
			case "proof":
				v.proof = nil
			case "original":
				v.history.receipt = AccessReceipt{}
			case "recovery":
				v.recovery.AuthorizationSHA256 = strings.Repeat("f", 64)
			case "storage":
				v.storage = host.PBMStorageConfiguration{}
			case "evidence":
				v.evidence.PreviousVersion.Version += "0"
			case "handover":
				v.handover.Converged = false
			case "request":
				v.request = ParsedApplicationRotationRequest{}
			case "grace":
				var wire ApplicationRotationRequest
				if json.Unmarshal(retirementJSON(t, v.request.request), &wire) != nil {
					t.Fatal("clone")
				}
				wire.Review.Lifecycle.RetirementMode = "after-grace"
				wire.Review.Lifecycle.GraceHours = 24
				wire = rotationRequestFixture(t, wire.Review)
				var err error
				v.request, err = ParseApplicationRotationRequest(retirementJSON(t, wire), wire.IssuedAt)
				if err != nil {
					t.Fatal(err)
				}
			}
			if v.matches(v.result, v.at, v.at, v.at) != (fault == "none") {
				t.Fatal("independent input binding", fault)
			}
		})
	}
}

func rotationPostWriteFixture(i hostmongo.ApplicationRotationRetirementIntent, at time.Time) hostmongo.ApplicationRotationPostWrite {
	old, next := i.OldConnections, i.NewConnections
	old.StartedAt, old.ObservedAt = at, at
	next.StartedAt, next.ObservedAt = at, at
	return hostmongo.ApplicationRotationPostWrite{OldConnections: old, NewConnections: next, Primary: hostmongo.PrimarySnapshot{ReplicaSet: i.ReplicaSet, Node: i.MemberDNS + ":27017", ClusterTime: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 2}, ObservedAt: at}}
}
