// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// This fixture exercises evidence assembly, not the native mutation authority.
func TestApplicationRotationPreparationResultBindsDurableEvidence(t *testing.T) {
	for _, fault := range []string{"none", "request", "desired", "intent", "prepared-link", "prepared", "credential-link", "credential-hash", "address", "proof-link", "proof", "time", "future", "expired", "publication", "missing", "tampered", "unknown", "detached"} {
		t.Run(fault, func(t *testing.T) {
			a, intent, _ := rotationPrepareIntentFixture(t)
			p := a.state
			_, _, _, _, review := rotationReviewFixture(t)
			wire := rotationRequestFixture(t, review)
			request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, wire), wire.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			p.requestSHA256 = request.SHA256()
			p.started = wire.IssuedAt
			intent.StartedAt = p.started.Add(time.Millisecond)
			p.intent = &intent
			prepared := hostmongo.ApplicationRotationPrepared{Intent: intent, Standby: intent.Standby}
			prepared.Standby.State = "active"
			prepared.Standby.ObservedAt = p.started.Add(3 * time.Millisecond)
			p.prepared = &prepared
			address := "10.0.0.4"
			now := p.started.Add(10 * time.Millisecond)
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			}()
			first := rotationPrepareIntentRecord{Schema: "HostApplicationRotationPrepareIntentV2", Request: wire, Desired: p.desired, Intent: intent, RecordedAt: p.started.Add(2 * time.Millisecond)}
			if fault == "request" {
				first.Request.ApprovalSHA256 = strings.Repeat("e", 64)
			}
			if fault == "desired" {
				first.Desired.OperationID = "op-bbbbbbbbbbbbbbbb"
			}
			if fault == "intent" {
				first.Intent.CredentialSHA256 = strings.Repeat("e", 64)
			}
			if err := p.write(root, 0, first); err != nil {
				t.Fatal(err)
			}
			second := rotationPreparedRecord{"HostApplicationRotationPreparedV1", maintenanceDigest(p.files[0].data), prepared, p.started.Add(4 * time.Millisecond)}
			if fault == "prepared-link" {
				second.IntentSHA256 = strings.Repeat("e", 64)
			}
			if fault == "prepared" {
				second.Prepared.Standby.UserID = strings.Repeat("e", 32)
			}
			if err := p.write(root, 1, second); err != nil {
				t.Fatal(err)
			}
			third := rotationCredentialIntentRecord{"HostApplicationRotationCredentialIntentV1", maintenanceDigest(p.files[1].data), p.desired.Standby.Name, address, p.credentialSHA256, p.started.Add(5 * time.Millisecond)}
			if fault == "credential-link" {
				third.PreparedSHA256 = strings.Repeat("e", 64)
			}
			if fault == "credential-hash" {
				third.CredentialSHA256 = strings.Repeat("e", 64)
			}
			if fault == "address" {
				third.Address = "10.0.0.5"
			}
			if err := p.write(root, 2, third); err != nil {
				t.Fatal(err)
			}
			proof := hostmongo.ApplicationAccessProof{User: third.User, Address: third.Address, Database: p.desired.Standby.Databases[0], Authenticated: true, WriteReadVerified: p.desired.Standby.Role == "readWrite", AdminReadRefused: true, WrongPasswordRefused: true, ObservedAt: p.started.Add(6 * time.Millisecond)}
			fourth := rotationCredentialResultRecord{"HostApplicationRotationCredentialResultV1", maintenanceDigest(p.files[2].data), proof, p.started.Add(7 * time.Millisecond)}
			if fault == "proof-link" {
				fourth.IntentSHA256 = strings.Repeat("e", 64)
			}
			if fault == "proof" {
				fourth.Proof.WrongPasswordRefused = false
			}
			if fault == "time" {
				fourth.RecordedAt = third.RecordedAt
			}
			if fault == "future" {
				fourth.RecordedAt = now.Add(time.Second)
			}
			if err := p.write(root, 3, fourth); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "expired":
				now = wire.ValidUntil
			case "publication":
				p.publicationAttempted = true
			case "missing":
				p.files[2] = nil
			case "tampered":
				if err := root.WriteFile(rotationPreparationNames[1], []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "unknown":
				if err := root.WriteFile("application-rotation.foreign.json", []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "detached":
				p = &rotationPreparationState{}
			}
			result, err := p.completedResult(root, request, address, now)
			if fault != "none" {
				if err == nil || result.Schema != "" {
					t.Fatal("invalid evidence accepted", fault)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if result.Schema != "HostApplicationRotationPreparationResultV1" || result.RequestSHA256 != request.SHA256() || result.Prepared != prepared || result.Proof != proof || result.IntentSHA256 != maintenanceDigest(p.files[0].data) || result.PreparedSHA256 != maintenanceDigest(p.files[1].data) || result.CredentialIntentSHA256 != maintenanceDigest(p.files[2].data) || result.CredentialResultSHA256 != maintenanceDigest(p.files[3].data) || result.RecordedAt != fourth.RecordedAt {
				t.Fatal("receipt binding")
			}
			before, err := json.Marshal(p.desired)
			if err != nil {
				t.Fatal(err)
			}
			result.Desired.Users[0].Name = "changed"
			result.Desired.Standby.Databases[0] = "changed"
			after, err := json.Marshal(p.desired)
			if err != nil || string(before) != string(after) {
				t.Fatal("returned inventory aliases custody")
			}
			if _, err := p.completedResult(root, request, address, now); err != nil {
				t.Fatal("result mutation changed retained evidence", err)
			}
		})
	}
}
