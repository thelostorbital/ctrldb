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

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthOriginalSecretRecords(t *testing.T, s *diskGrowthSource) []growthSecretTarget {
	t.Helper()
	at := approvedAt(s.approval).Add(time.Minute)
	escrow, err := s.plan.EscrowRequests(at)
	if err != nil {
		t.Fatal(err)
	}
	access, err := s.plan.AccessRequests(at)
	if err != nil {
		t.Fatal(err)
	}
	var targets []growthSecretTarget
	for _, group := range [][]provision.ResourceCreationRequest{escrow, access} {
		for _, request := range group {
			if request.Collection != "secrets" {
				continue
			}
			kind, schema := request.ResourceID, "DeploymentEscrowSecret"
			if strings.HasPrefix(kind, "access-") {
				schema = "DeploymentAccessSecret"
			}
			var body provision.EscrowSecretBody
			if json.Unmarshal(request.Body, &body) != nil {
				t.Fatal("fixture body")
			}
			var regions []string
			for _, r := range body.Secret.Replication.UserManaged.Replicas {
				regions = append(regions, r.Location)
			}
			identity := EscrowSinkIdentity{escrowKey(kind), "projects/" + s.inputs.Project + "/secrets/" + body.SecretID, at.Add(time.Second)}
			target := growthSecretTarget{identity, body.Secret.Labels["environment"], sinkPurpose(identity.Key), regions}
			var response map[string]any
			if json.Unmarshal(growthSourceJSON(t, body.Secret), &response) != nil {
				t.Fatal("fixture secret")
			}
			response["name"] = "projects/" + s.number + "/secrets/" + body.SecretID
			response["createTime"] = identity.CreatedAt.Format(time.RFC3339Nano)
			response["etag"] = `"fictional-secret"`
			raw := growthSourceJSON(t, response)
			metadata, err := parseHostSecretSink(raw, identity, s.number, target.Environment, target.Purpose, regions)
			if err != nil {
				t.Fatal(err)
			}
			id := "11111111-1111-4111-8111-111111111111"
			prep := growthSecretPreparation{"DeploymentEscrowPreparationV1", sdkEscrowTarget{Account: s.inputs.Account, Project: s.inputs.Project, Kind: kind, RequestID: id, Body: request.Body}, s.completion.Dependencies, json.RawMessage(`{}`), at.Add(30 * time.Second)}
			intent := growthInstanceIntent{Schema: schema + "IntentV1", Scope: s.approval.Scope(), Request: request, RequestID: id, DispatchedAt: at, AuthorizedUntil: prep.ValidUntil, Ownership: growthSourceOwner(t, s.approval, at.Add(-time.Millisecond)), Preparation: growthSourceJSON(t, prep), ParentCreation: json.RawMessage(`{}`), PriorCreationSHA256: strings.Repeat("a", 64)}
			proof := growthSourceJSON(t, growthSecretProof{"DeploymentEscrowVerifiedV1", id, growthSourceJSON(t, growthSecretReadback{identity, growthSourceJSON(t, metadata)}), s.completion.Dependencies, at.Add(2 * time.Second)})
			prefix := "deployment-" + kind + "-" + s.approval.Scope().OperationID + "-" + kind
			growthSourceWrite(t, s.directory, prefix+".intent.json", intent)
			growthSourceWrite(t, s.directory, prefix+".result.json", growthCreationResult{schema + "ResultV1", id, raw, true, at.Add(time.Second)})
			growthSourceWrite(t, s.directory, prefix+".verification.json", growthVerificationAttempt{schema + "VerificationAttemptV1", id, proof, true, at.Add(3 * time.Second)})
			growthSourceWrite(t, s.directory, prefix+".verified.json", growthCreationVerified{schema + "VerifiedV1", id, proof, growthSourceOwner(t, s.approval, at.Add(time.Second))})
			targets = append(targets, target)
		}
	}
	return targets
}

func TestDiskGrowthOriginalSecretsRequireCreationAndVerification(t *testing.T) {
	dir, a, now := growthSourceFixture(t)
	s, err := readDiskGrowthSource(dir, a.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	want := growthOriginalSecretRecords(t, s)
	got, err := s.originalSecrets()
	if err != nil || len(got) != 6 || !sameGrowthRecord(got, want) {
		t.Fatal("original secret identities", err)
	}
	kind := "access-ca"
	prefix := "deployment-" + kind + "-" + a.Scope().OperationID + "-" + kind
	originals := map[string][]byte{}
	for _, suffix := range []string{"intent", "result", "verification", "verified"} {
		originals[suffix] = s.files[prefix+"."+suffix+".json"]
	}
	for _, fault := range []string{"missing", "scope", "request", "failed", "unverified", "response", "readback", "target", "expired", "owner", "proof time", "dependency", "prior", "unknown", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			defer func() {
				for suffix, raw := range originals {
					if os.WriteFile(filepath.Join(dir.Path(), prefix+"."+suffix+".json"), raw, 0600) != nil {
						t.Fatal("restore")
					}
				}
			}()
			var intent growthInstanceIntent
			var result growthCreationResult
			var attempt growthVerificationAttempt
			var verified growthCreationVerified
			var proof growthSecretProof
			var prepared growthSecretPreparation
			if json.Unmarshal(originals["intent"], &intent) != nil || json.Unmarshal(originals["result"], &result) != nil || json.Unmarshal(originals["verification"], &attempt) != nil || json.Unmarshal(originals["verified"], &verified) != nil || json.Unmarshal(verified.Proof, &proof) != nil || json.Unmarshal(intent.Preparation, &prepared) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "scope":
				intent.Scope.OperationID = "op-9999999999999999"
			case "request":
				intent.Request.Body = json.RawMessage(`{}`)
			case "failed":
				result.TransportSucceeded = false
			case "unverified":
				attempt.Succeeded = false
			case "response":
				result.Response = []byte(strings.Replace(string(result.Response), "fictional-secret", "changed-secret", 1))
			case "readback":
				proof.Result = json.RawMessage(`{}`)
			case "target":
				prepared.Target.Project = "foreign-project"
			case "expired":
				prepared.ValidUntil = intent.DispatchedAt
			case "owner":
				verified.Ownership = json.RawMessage(`{}`)
			case "proof time":
				proof.ObservedAt = result.ReceivedAt.Add(-time.Nanosecond)
			case "dependency":
				proof.Dependencies = json.RawMessage(`{"Instance":{},"Dependencies":{}}`)
				prepared.Dependencies = proof.Dependencies
			case "prior":
				intent.PriorCreationSHA256 = ""
			}
			intent.Preparation = growthSourceJSON(t, prepared)
			verified.Proof = growthSourceJSON(t, proof)
			attempt.Evidence = verified.Proof
			values := map[string]any{"intent": intent, "result": result, "verification": attempt, "verified": verified}
			for suffix, value := range values {
				raw := growthSourceJSON(t, value)
				if suffix == "result" {
					switch fault {
					case "unknown":
						raw = append([]byte(`{"extra":true,`), raw[1:]...)
					case "duplicate":
						raw = append([]byte(`{"TransportSucceeded":true,`), raw[1:]...)
					}
				}
				if os.WriteFile(filepath.Join(dir.Path(), prefix+"."+suffix+".json"), raw, 0600) != nil {
					t.Fatal("fault write")
				}
			}
			if fault == "missing" {
				if os.Remove(filepath.Join(dir.Path(), prefix+".result.json")) != nil {
					t.Fatal("remove")
				}
			}
			fresh, e := readDiskGrowthSource(dir, a.Scope().OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			if value, e := fresh.originalSecrets(); e == nil || value != nil {
				t.Fatal("invalid historical secret accepted")
			}
			if s.unchanged() {
				t.Fatal("changed custody was not detected")
			}
		})
	}
}
