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

func growthRecoveryTags(t *testing.T, s *diskGrowthSource) growthBackupTags {
	t.Helper()
	at := approvedAt(s.approval).Add(time.Minute)
	requests, err := s.plan.BackupStorageRequests(at)
	if err != nil {
		t.Fatal(err)
	}
	tags := growthBackupTags{"tagKeys/7001", "tagValues/8001", "tagValues/8002"}
	for _, request := range requests {
		kind := request.ResourceID
		if kind != "backup-tag-key" && kind != "backup-tag-home" && kind != "backup-tag-dr" {
			continue
		}
		var body provision.BackupTagBody
		if json.Unmarshal(request.Body, &body) != nil {
			t.Fatal("tag body")
		}
		parent, name := "projects/"+s.number, tags.Key
		if kind == "backup-tag-home" {
			parent, name = tags.Key, tags.Home
		}
		if kind == "backup-tag-dr" {
			parent, name = tags.Key, tags.DR
		}
		dispatch := growthSourceJSON(t, struct {
			Parent      string `json:"parent"`
			ShortName   string `json:"shortName"`
			Description string `json:"description"`
		}{parent, body.ShortName, body.Description})
		id := "11111111-1111-4111-8111-111111111111"
		prepared := growthBackupPreparation{"DeploymentBackupStoragePreparationV1", sdkBackupStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project, Kind: kind, RequestID: id, Body: dispatch}, s.completion.Dependencies, json.RawMessage(`{}`), at.Add(30 * time.Second)}
		intent := growthInstanceIntent{Schema: "DeploymentBackupStorageIntentV1", Scope: s.approval.Scope(), Request: request, RequestID: id, DispatchedAt: at, AuthorizedUntil: at.Add(30 * time.Second), Ownership: growthSourceOwner(t, s.approval, at.Add(-time.Millisecond)), Preparation: growthSourceJSON(t, prepared), ParentCreation: json.RawMessage(`{}`), PriorCreationSHA256: strings.Repeat("a", 64)}
		prefix := "deployment-" + kind + "-" + s.approval.Scope().OperationID + "-" + kind
		growthSourceWrite(t, s.directory, prefix+".intent.json", intent)
		growthSourceWrite(t, s.directory, prefix+".result.json", growthCreationResult{"DeploymentBackupStorageResultV1", id, []byte(`{"name":"operations/example","done":true}`), true, at.Add(time.Second)})
		observed := growthSourceJSON(t, struct{ Name, Parent, ShortName string }{name, parent, body.ShortName})
		proof := growthSourceJSON(t, growthBackupProof{"DeploymentBackupStorageVerifiedV1", id, observed, s.completion.Dependencies, at.Add(2 * time.Second)})
		growthSourceWrite(t, s.directory, prefix+".verification.json", growthVerificationAttempt{"DeploymentBackupStorageVerificationAttemptV1", id, proof, true, at.Add(3 * time.Second)})
		growthSourceWrite(t, s.directory, prefix+".verified.json", growthCreationVerified{"DeploymentBackupStorageVerifiedV1", id, proof, growthSourceOwner(t, s.approval, at.Add(time.Second))})
	}
	return tags
}

func TestDiskGrowthOriginalBackupTags(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	want := growthRecoveryTags(t, source)
	got, err := source.originalBackupTags()
	if err != nil || got != want {
		t.Fatal("original tags", got, err)
	}
	if _, err := source.originalBackupRecord("../foreign"); err == nil {
		t.Fatal("foreign kind")
	}
	// Change both copies of the verification proof so rejection must come from
	// semantic binding, not just the equality of the two journal copies.
	for _, fault := range []string{"parent", "short name", "kind", "zero", "malformed id", "alias", "unknown", "duplicate", "shared value", "failed operation", "duplicate operation", "target parent", "target account", "custody"} {
		t.Run(fault, func(t *testing.T) {
			kind := "backup-tag-dr"
			prefix := "deployment-" + kind + "-" + approval.Scope().OperationID + "-" + kind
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
			var verified growthCreationVerified
			var attempt growthVerificationAttempt
			var proof growthBackupProof
			if json.Unmarshal(originals[prefix+".verified.json"], &verified) != nil || json.Unmarshal(originals[prefix+".verification.json"], &attempt) != nil || json.Unmarshal(verified.Proof, &proof) != nil {
				t.Fatal("fixture")
			}
			var value struct{ Name, Parent, ShortName string }
			if json.Unmarshal(proof.Result, &value) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "parent":
				value.Parent = "tagKeys/7002"
			case "short name":
				value.ShortName = BackupHome
			case "kind":
				value.Name = "tagKeys/8002"
			case "zero":
				value.Name = "tagValues/0"
			case "malformed id":
				value.Name = "tagValues/not-a-number"
			case "shared value":
				value.Name = want.Home
			}
			proof.Result = growthSourceJSON(t, value)
			switch fault {
			case "alias":
				proof.Result = []byte(`{"name":"tagValues/8002","Parent":"tagKeys/7001","ShortName":"permanent-dr"}`)
			case "unknown":
				proof.Result = append([]byte(`{"extra":true,`), proof.Result[1:]...)
			case "duplicate":
				proof.Result = append([]byte(`{"Name":"tagValues/8002",`), proof.Result[1:]...)
			}
			verified.Proof = growthSourceJSON(t, proof)
			attempt.Evidence = verified.Proof
			growthSourceWrite(t, dir, prefix+".verified.json", verified)
			growthSourceWrite(t, dir, prefix+".verification.json", attempt)
			if fault == "target parent" || fault == "target account" {
				var intent growthInstanceIntent
				var prepared growthBackupPreparation
				if json.Unmarshal(originals[prefix+".intent.json"], &intent) != nil || json.Unmarshal(intent.Preparation, &prepared) != nil {
					t.Fatal("fixture")
				}
				if fault == "target account" {
					prepared.Target.Account = "other@example.invalid"
				} else {
					prepared.Target.Body = []byte(`{"parent":"tagKeys/7002","shortName":"permanent-dr","description":"foreign"}`)
				}
				intent.Preparation = growthSourceJSON(t, prepared)
				growthSourceWrite(t, dir, prefix+".intent.json", intent)
			}
			if fault == "failed operation" || fault == "duplicate operation" || fault == "custody" {
				var result growthCreationResult
				if json.Unmarshal(originals[prefix+".result.json"], &result) != nil {
					t.Fatal("fixture")
				}
				switch fault {
				case "failed operation":
					result.Response = []byte(`{"done":true,"error":{"code":7}}`)
				case "duplicate operation":
					result.Response = []byte(`{"done":true,"error":{"code":7},"error":null}`)
				case "custody":
					result.TransportSucceeded = false
				}
				growthSourceWrite(t, dir, prefix+".result.json", result)
			}
			if source.unchanged() {
				t.Fatal("changed records retained custody")
			}
			fresh, e := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = fresh.originalBackupTags(); e == nil {
				t.Fatal("invalid tag evidence accepted")
			}
		})
	}
}
