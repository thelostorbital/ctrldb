// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func testEscrowReceipt(p EscrowProtectionPermit, desired host.EscrowConfiguration, now time.Time) EscrowWriteReceipt {
	r := EscrowWriteReceipt{Schema: "HostEscrowWriteV1", ClaimSHA256: p.ClaimSHA256, ConfigurationSHA256: p.ConfigurationSHA256, ProtectionSHA256: p.ProtectionSHA256, StartedAt: now, Versions: []EscrowVersionWrite{}, Complete: true}
	for _, target := range desired.Secrets() {
		parts := strings.Split(target.Name, "/")
		r.Versions = append(r.Versions, EscrowVersionWrite{Key: target.Key, Version: "projects/" + p.ProjectNumber + "/secrets/" + parts[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now, Etag: `"etag"`})
	}
	return r
}
func testAccessReceipt(p AccessProtectionPermit, desired host.AccessConfiguration, operationID string, now time.Time) AccessReceipt {
	version := func(parent, key string) EscrowVersionWrite {
		parts := strings.Split(parent, "/")
		return EscrowVersionWrite{Key: key, Version: "projects/" + p.ProjectNumber + "/secrets/" + parts[3] + "/versions/1", SHA256: strings.Repeat("a", 64), AddedAt: now, Etag: `"etag"`}
	}
	r := AccessReceipt{Schema: "HostAccessWriteV3", ClaimSHA256: p.ClaimSHA256, ConfigurationSHA256: p.ConfigurationSHA256, ProtectionSHA256: p.ProtectionSHA256, StartedAt: now, CA: version(desired.CASecret(), "ca"), Profiles: []AccessProfileReceipt{}, Complete: true}
	for i, profile := range desired.Profiles() {
		proof := hostmongo.ApplicationAccessProof{User: profile.User, Address: "10.20.0.2", Database: profile.Databases[0], Authenticated: true, WriteReadVerified: profile.Role == "readWrite", WrongPasswordRefused: true, AdminReadRefused: true, ObservedAt: now}
		r.Profiles = append(r.Profiles, AccessProfileReceipt{Profile: profile.Name, User: profile.User, Secret: version(profile.Secret, "app-"+profile.Name), Created: true, Identity: hostmongo.ApplicationUserState{User: profile.User, AuthDB: "admin", UserID: fmt.Sprintf("%032x", i+1), OperationID: operationID, State: "active", DocumentSHA256: strings.Repeat("b", 64), ObservedAt: now}, Standby: hostmongo.ApplicationUserState{User: profile.StandbyUser, AuthDB: "admin", UserID: fmt.Sprintf("%032x", i+100), OperationID: operationID, State: "authorizationLocked", DocumentSHA256: strings.Repeat("c", 64), ObservedAt: now}, Proof: proof})
	}
	return r
}
func testStorageReceipt(p PBMStorageProtectionPermit, now time.Time) PBMStorageReceipt {
	epoch := hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}
	i := hostmongo.PBMStorageWriteIntent{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("b", 64), ConfigurationSHA256: p.Request.ConfigurationSHA256, ManifestSHA256: p.Request.ManifestSHA256, Epoch: epoch}
	o := hostmongo.PBMStorageSnapshot{ConfigID: i.ConfigID, DocumentSHA256: i.DocumentSHA256, ConfigurationSHA256: i.ConfigurationSHA256, ManifestSHA256: i.ManifestSHA256, Epoch: epoch, ClusterTime: epoch, ObservedAt: now}
	return PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: p.Request.ClaimSHA256, ContainerID: p.Request.ContainerID, ProtectionSHA256: p.ProtectionSHA256, Intent: i, Observed: o}
}
func TestEscrowReceiptRejectsForeignOrAmbiguousReports(t *testing.T) {
	_, desired, pub, key, p, now := escrowPermitFixture(t)
	doc, _ := json.Marshal(p)
	v, err := VerifyEscrowPermit(pub, doc, ed25519.Sign(key, doc), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"valid", "partial", "empty-failure", "empty-success", "claim", "protection", "configuration", "foreign-version", "alias", "duplicate", "reordered", "missing", "private-field", "controller-verified", "before-permit", "after-permit", "future", "etag", "false-completion"} {
		t.Run(fault, func(t *testing.T) {
			r := testEscrowReceipt(p, desired, now.Add(time.Second))
			success := true
			switch fault {
			case "partial":
				success = false
				r.Complete = false
				r.Versions = r.Versions[:2]
			case "empty-failure":
				success = false
				r = EscrowWriteReceipt{}
			case "empty-success":
				r = EscrowWriteReceipt{}
			case "claim":
				r.ClaimSHA256 = strings.Repeat("f", 64)
			case "protection":
				r.ProtectionSHA256 = strings.Repeat("f", 64)
			case "configuration":
				r.ConfigurationSHA256 = strings.Repeat("f", 64)
			case "foreign-version":
				r.Versions[0].Version = "projects/999/secrets/foreign/versions/1"
			case "alias":
				r.Versions[0].Version = strings.TrimSuffix(r.Versions[0].Version, "1") + "latest"
			case "duplicate":
				r.Versions[1] = r.Versions[0]
			case "reordered":
				r.Versions[0], r.Versions[1] = r.Versions[1], r.Versions[0]
			case "missing":
				r.Versions = r.Versions[:3]
			case "controller-verified":
				r.ControllerVerified = true
			case "before-permit":
				r.StartedAt = now.Add(-time.Second)
			case "after-permit":
				r.Versions[0].AddedAt = p.ValidUntil
			case "future":
				r.Versions[0].AddedAt = now.Add(3 * time.Second)
			case "etag":
				r.Versions[0].Etag = "bad"
			case "false-completion":
				success = false
			}
			raw, _ := json.Marshal(r)
			if fault == "private-field" {
				raw = append(raw[:len(raw)-1], []byte(`,"password":"forbidden"}`)...)
			}
			err := v.ValidateEscrowReceipt(raw, desired, success, now.Add(2*time.Second))
			want := fault == "valid" || fault == "partial" || fault == "empty-failure"
			if (err == nil) != want {
				t.Fatal("unexpected receipt acceptance", err)
			}
		})
	}
}
func TestStorageReceiptBindsInsertAndReadback(t *testing.T) {
	input, runner, pub, key := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: PBMStorageProtectionRequest{ClaimSHA256: strings.Repeat("a", 64), ContainerID: strings.Repeat("b", 64), Project: runner.Request.Project, Zone: runner.Request.Zone, InstanceID: runner.Request.InstanceID, ManifestSHA256: desired.ManifestRevision(), ConfigurationSHA256: desired.SHA256(), ExpiresAt: runner.Request.ExpiresAt}, ProtectionSHA256: strings.Repeat("c", 64), ObservedAt: now, ValidUntil: now.Add(time.Minute)}
	doc, _ := json.Marshal(p)
	v, err := VerifyPBMStoragePermit(pub, doc, ed25519.Sign(key, doc), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"valid", "partial", "empty-failure", "empty-success", "claim", "container", "protection", "config-id", "document", "configuration", "epoch", "clock", "future", "before-permit", "private-field", "stage-empty", "stage-partial", "stage-success", "stage-unknown", "stage-forged-claim"} {
		t.Run(fault, func(t *testing.T) {
			r := testStorageReceipt(p, now.Add(time.Second))
			success := true
			switch fault {
			case "stage-empty":
				success = false
				r = PBMStorageReceipt{FailureStage: "database-insert"}
			case "stage-partial":
				success = false
				r.FailureStage = "storage-completion"
			case "stage-success":
				r.FailureStage = "database-insert"
			case "stage-unknown":
				success = false
				r = PBMStorageReceipt{FailureStage: "raw error with credentials"}
			case "stage-forged-claim":
				success = false
				r.FailureStage = "database-insert"
				r.ClaimSHA256 = strings.Repeat("d", 64)

			case "partial":
				success = false
			case "empty-failure":
				success = false
				r = PBMStorageReceipt{}
			case "empty-success":
				r = PBMStorageReceipt{}
			case "claim":
				r.ClaimSHA256 = strings.Repeat("d", 64)
			case "container":
				r.ContainerID = strings.Repeat("d", 64)
			case "protection":
				r.ProtectionSHA256 = strings.Repeat("d", 64)
			case "config-id":
				r.Observed.ConfigID = strings.Repeat("2", 24)
			case "document":
				r.Observed.DocumentSHA256 = strings.Repeat("d", 64)
			case "configuration":
				r.Intent.ConfigurationSHA256 = strings.Repeat("d", 64)
				r.Observed.ConfigurationSHA256 = r.Intent.ConfigurationSHA256
			case "epoch":
				r.Observed.Epoch.Increment++
			case "clock":
				r.Observed.ClusterTime.Seconds += 31
			case "future":
				r.Observed.ObservedAt = now.Add(3 * time.Second)
			case "before-permit":
				r.Observed.ObservedAt = now.Add(-time.Second)
			}
			raw, _ := json.Marshal(r)
			if fault == "private-field" {
				raw = append(raw[:len(raw)-1], []byte(`,"password":"forbidden"}`)...)
			}
			err := v.ValidateStorageReceipt(raw, desired, success, now.Add(2*time.Second))
			want := fault == "valid" || fault == "partial" || fault == "empty-failure" || fault == "stage-empty" || fault == "stage-partial"
			if (err == nil) != want {
				t.Fatal("unexpected receipt acceptance", err)
			}
		})
	}
}

func TestReceiptValidationRequiresVerifiedPermit(t *testing.T) {
	now := time.Now().UTC()
	escrow, _ := json.Marshal(EscrowWriteReceipt{})
	storage, _ := json.Marshal(PBMStorageReceipt{})
	for _, permit := range []*SignedEscrowProtection{nil, {}} {
		if permit.ValidateEscrowReceipt(escrow, host.EscrowConfiguration{}, false, now) == nil {
			t.Fatal("unverified escrow permit accepted")
		}
	}
	for _, permit := range []*SignedPBMStorageProtection{nil, {}} {
		if permit.ValidateStorageReceipt(storage, host.PBMStorageConfiguration{}, false, now) == nil {
			t.Fatal("unverified storage permit accepted")
		}
	}
}
