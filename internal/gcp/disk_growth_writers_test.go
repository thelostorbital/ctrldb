// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func growthRecoveryWriters(t *testing.T, s *diskGrowthSource) growthBackupWriters {
	t.Helper()
	at := approvedAt(s.approval).Add(time.Minute)
	requests, err := s.plan.IdentityRequests(at)
	if err != nil {
		t.Fatal(err)
	}
	var writers growthBackupWriters
	var host json.RawMessage
	prior := strings.Repeat("a", 64)
	for i, request := range requests {
		kind := request.ResourceID
		schema := "DeploymentHostIdentity"
		if kind == "transfer-identity" {
			schema = "DeploymentTransferIdentity"
		}
		id := "11111111-1111-4111-8111-111111111111"
		var body provisionedIdentityBody
		if json.Unmarshal(request.Body, &body) != nil {
			t.Fatal("identity request")
		}
		email := body.AccountID + "@" + s.inputs.Project + ".iam.gserviceaccount.com"
		uid := "104000000000000000001"
		if i == 1 {
			uid = "104000000000000000002"
		}
		identity := provisionedIdentityWire{IAMServiceAccountObservation: IAMServiceAccountObservation{Email: email, Name: "projects/" + s.inputs.Project + "/serviceAccounts/" + email, ProjectID: s.inputs.Project, UniqueID: uid, Etag: "fictional-etag"}, DisplayName: body.ServiceAccount.DisplayName, Description: body.ServiceAccount.Description}
		dependencies := growthSourceJSON(t, struct{ Address, Host json.RawMessage }{json.RawMessage(`{"Address":{"id":"123"}}`), host})
		preparation := growthIdentityPreparation{"DeploymentIdentityPreparationV1", s.approval.Scope(), sdkIdentityInsertTarget{s.inputs.Account, s.inputs.Project, kind, id, request.Body}, dependencies, json.RawMessage(`{}`), at.Add(30 * time.Second)}
		intent := growthInstanceIntent{Schema: schema + "IntentV1", Scope: s.approval.Scope(), Request: request, RequestID: id, DispatchedAt: at, AuthorizedUntil: at.Add(30 * time.Second), Ownership: growthSourceOwner(t, s.approval, at.Add(-time.Millisecond)), Preparation: growthSourceJSON(t, preparation), ParentCreation: json.RawMessage(`{}`), PriorCreationSHA256: prior}
		result := growthCreationResult{schema + "ResultV1", id, growthSourceJSON(t, identity), true, at.Add(time.Second)}
		readback := growthSourceJSON(t, growthIdentityReadback{identity, []iamKeyWire{}, iamPolicyWire{Etag: "fictional-policy", Version: 1}})
		proof := growthSourceJSON(t, growthIdentityProof{"DeploymentIdentityVerifiedV1", s.approval.Scope(), id, backupHash(intent.Preparation), backupHash(result.Response), readback, dependencies, at, result.ReceivedAt, at.Add(2 * time.Second)})
		prefix := "deployment-" + kind + "-" + s.approval.Scope().OperationID + "-" + kind
		records := []json.RawMessage{
			growthSourceWrite(t, s.directory, prefix+".intent.json", intent),
			growthSourceWrite(t, s.directory, prefix+".result.json", result),
			growthSourceWrite(t, s.directory, prefix+".verification.json", growthVerificationAttempt{schema + "VerificationAttemptV1", id, proof, true, at.Add(3 * time.Second)}),
			growthSourceWrite(t, s.directory, prefix+".verified.json", growthCreationVerified{schema + "VerifiedV1", id, proof, growthSourceOwner(t, s.approval, at.Add(time.Second))}),
		}
		if kind == "host-identity" {
			writers.Home = identity.IAMServiceAccountObservation
			host = readback
			prior = backupHash(growthSourceJSON(t, struct {
				Schema  string
				Scope   control.DeploymentOwnershipScope
				Records []json.RawMessage
			}{schema + "CreationEvidenceV1", s.approval.Scope(), records}))
		} else {
			writers.DR = identity.IAMServiceAccountObservation
		}
	}
	return writers
}

func TestDiskGrowthOriginalBackupWriters(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	want := growthRecoveryWriters(t, source)
	got, err := source.originalBackupWriters()
	if err != nil || got != want {
		t.Fatal("original writers", got, err)
	}
	for _, fault := range []string{"missing", "shared id", "response id", "response disabled", "response project", "failed", "proof hash", "proof scope", "proof time", "readback id", "keys", "null keys", "bindings", "policy etag", "prior", "parent", "dependency host", "target", "expired preparation", "stale dispatch", "unverified", "duplicate", "unknown"} {
		t.Run(fault, func(t *testing.T) {
			prefix := "deployment-transfer-identity-" + approval.Scope().OperationID + "-transfer-identity"
			originals := map[string][]byte{}
			for _, suffix := range []string{"intent", "result", "verification", "verified"} {
				name := prefix + "." + suffix + ".json"
				raw, e := os.ReadFile(filepath.Join(dir.Path(), name))
				if e != nil {
					t.Fatal(e)
				}
				originals[name] = raw
			}
			defer func() {
				for name, raw := range originals {
					if os.WriteFile(filepath.Join(dir.Path(), name), raw, 0600) != nil {
						t.Fatal("restore")
					}
				}
			}()
			var intent growthInstanceIntent
			var result growthCreationResult
			var attempt growthVerificationAttempt
			var verified growthCreationVerified
			var proof growthIdentityProof
			var readback growthIdentityReadback
			if json.Unmarshal(originals[prefix+".intent.json"], &intent) != nil || json.Unmarshal(originals[prefix+".result.json"], &result) != nil || json.Unmarshal(originals[prefix+".verification.json"], &attempt) != nil || json.Unmarshal(originals[prefix+".verified.json"], &verified) != nil || json.Unmarshal(verified.Proof, &proof) != nil || json.Unmarshal(proof.Identity, &readback) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "shared id", "response id", "response disabled", "response project":
				var identity provisionedIdentityWire
				if json.Unmarshal(result.Response, &identity) != nil {
					t.Fatal("fixture")
				}
				if fault == "shared id" {
					identity.UniqueID = want.Home.UniqueID
					readback.Identity.UniqueID = want.Home.UniqueID
				}
				if fault == "response id" {
					identity.UniqueID = "104000000000000000099"
				}
				if fault == "response disabled" {
					identity.Disabled = true
				}
				if fault == "response project" {
					identity.ProjectID = "other-project"
				}
				result.Response = growthSourceJSON(t, identity)
				proof.ResponseSHA256 = backupHash(result.Response)
			case "failed":
				result.TransportSucceeded = false
			case "proof hash":
				proof.ResponseSHA256 = strings.Repeat("b", 64)
			case "proof scope":
				proof.Scope.Project = "other-project"
			case "proof time":
				proof.ObservedAt = now
			case "readback id":
				readback.Identity.UniqueID = "104000000000000000099"
			case "keys":
				readback.Keys = []iamKeyWire{{Name: "unexpected", KeyType: "USER_MANAGED"}}
			case "null keys":
				readback.Keys = nil
			case "bindings":
				readback.Policy.Bindings = []iamBindingWire{{Role: "roles/viewer", Members: []string{"allUsers"}}}
			case "policy etag":
				readback.Policy.Etag = ""
			case "prior":
				intent.PriorCreationSHA256 = strings.Repeat("b", 64)
			case "parent":
				intent.ParentCreation = json.RawMessage(`{"foreign":true}`)
			case "dependency host":
				var deps struct{ Address, Host json.RawMessage }
				if json.Unmarshal(proof.Dependencies, &deps) != nil {
					t.Fatal("fixture")
				}
				deps.Host = json.RawMessage(`{}`)
				proof.Dependencies = growthSourceJSON(t, deps)
				var p growthIdentityPreparation
				if json.Unmarshal(intent.Preparation, &p) != nil {
					t.Fatal("fixture")
				}
				p.Dependencies = proof.Dependencies
				intent.Preparation = growthSourceJSON(t, p)
				proof.PreparationSHA256 = backupHash(intent.Preparation)
			case "target", "expired preparation":
				var p growthIdentityPreparation
				if json.Unmarshal(intent.Preparation, &p) != nil {
					t.Fatal("fixture")
				}
				if fault == "target" {
					p.Target.Account = "foreign@example.invalid"
				} else {
					p.ValidUntil = proof.ObservedAt
				}
				intent.Preparation = growthSourceJSON(t, p)
				proof.PreparationSHA256 = backupHash(intent.Preparation)
			case "stale dispatch":
				intent.DispatchedAt = intent.AuthorizedUntil
			case "unverified":
				attempt.Succeeded = false
			}
			proof.Identity = growthSourceJSON(t, readback)
			if fault == "duplicate" {
				proof.Identity = append([]byte(`{"Keys":[],`), proof.Identity[1:]...)
			}
			if fault == "unknown" {
				proof.Identity = append([]byte(`{"Unknown":true,`), proof.Identity[1:]...)
			}
			verified.Proof = growthSourceJSON(t, proof)
			attempt.Evidence = verified.Proof
			growthSourceWrite(t, dir, prefix+".intent.json", intent)
			growthSourceWrite(t, dir, prefix+".result.json", result)
			growthSourceWrite(t, dir, prefix+".verification.json", attempt)
			growthSourceWrite(t, dir, prefix+".verified.json", verified)
			if fault == "missing" {
				if os.Remove(filepath.Join(dir.Path(), prefix+".result.json")) != nil {
					t.Fatal("remove")
				}
			}
			if source.unchanged() {
				t.Fatal("changed writer retained custody")
			}
			fresh, e := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = fresh.originalBackupWriters(); e == nil {
				t.Fatal("invalid original writer accepted")
			}
		})
	}
}
