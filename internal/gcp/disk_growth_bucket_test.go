// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthRecoveryBucket(t *testing.T, s *diskGrowthSource, kind string) control.BucketDescriptor {
	t.Helper()
	at := approvedAt(s.approval).Add(time.Minute)
	requests, err := s.plan.BackupStorageRequests(at)
	if err != nil {
		t.Fatal(err)
	}
	var request provision.ResourceCreationRequest
	for _, r := range requests {
		if r.ResourceID == kind {
			request = r
		}
	}
	var body provision.BackupBucketBody
	if request.ResourceID == "" || json.Unmarshal(request.Body, &body) != nil {
		t.Fatal("bucket request fixture")
	}
	requestID := "11111111-1111-4111-8111-111111111111"
	preparation := growthBackupPreparation{"DeploymentBackupStoragePreparationV1", sdkBackupStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project, Kind: kind, RequestID: requestID, Body: request.Body}, s.completion.Dependencies, json.RawMessage(`{}`), at.Add(30 * time.Second)}
	intent := growthInstanceIntent{Schema: "DeploymentBackupStorageIntentV1", Scope: s.approval.Scope(), Request: request, RequestID: requestID, DispatchedAt: at, AuthorizedUntil: at.Add(30 * time.Second), Ownership: growthSourceOwner(t, s.approval, at.Add(-time.Millisecond)), Preparation: growthSourceJSON(t, preparation), ParentCreation: json.RawMessage(`{}`), PriorCreationSHA256: strings.Repeat("a", 64)}
	prefix := "deployment-" + kind + "-" + s.approval.Scope().OperationID + "-" + kind
	growthSourceWrite(t, s.directory, prefix+".intent.json", intent)
	var response map[string]any
	if json.Unmarshal(request.Body, &response) != nil {
		t.Fatal("bucket response fixture")
	}
	delete(response, "labels")
	response["generation"], response["projectNumber"], response["metageneration"] = "123", s.number, "1"
	response["timeCreated"], response["updated"], response["locationType"], response["etag"] = at, at, "region", "YWJjZA=="
	result := growthCreationResult{"DeploymentBackupStorageResultV1", requestID, growthSourceJSON(t, response), true, at.Add(time.Second)}
	growthSourceWrite(t, s.directory, prefix+".result.json", result)
	bucket := control.BucketDescriptor{Generation: 123, Identity: control.BucketIdentity{Name: body.Name, Project: s.inputs.Project, Location: body.Location}, TimeCreated: at}
	observed := growthBackupResult{bucket, growthSourceJSON(t, struct{ Settings string }{strings.Repeat("b", 64)})}
	proof := growthSourceJSON(t, growthBackupProof{"DeploymentBackupStorageVerifiedV1", requestID, growthSourceJSON(t, observed), s.completion.Dependencies, at.Add(2 * time.Second)})
	growthSourceWrite(t, s.directory, prefix+".verification.json", growthVerificationAttempt{"DeploymentBackupStorageVerificationAttemptV1", requestID, proof, true, at.Add(3 * time.Second)})
	growthSourceWrite(t, s.directory, prefix+".verified.json", growthCreationVerified{"DeploymentBackupStorageVerifiedV1", requestID, proof, growthSourceOwner(t, s.approval, at.Add(time.Second))})
	return bucket
}

func TestDiskGrowthOriginalBackupBucket(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"backup", "dr-backup"} {
		want := growthRecoveryBucket(t, source, kind)
		got, err := source.originalBackupBucket(kind)
		if err != nil || got != want {
			t.Fatal("original protected bucket", kind, got, err)
		}
	}
	if _, err := source.originalBackupBucket("control"); err == nil {
		t.Fatal("unrelated bucket kind accepted")
	}
	prefix := "deployment-backup-" + approval.Scope().OperationID + "-backup"
	for _, fault := range []string{"missing", "failed", "foreign generation", "foreign project", "wrong request", "wrong scope", "stale dispatch", "unverified", "wrong proof", "duplicate", "unknown", "late verification"} {
		t.Run(fault, func(t *testing.T) {
			suffix := ".result.json"
			switch fault {
			case "wrong request", "wrong scope", "stale dispatch":
				suffix = ".intent.json"
			case "unverified", "wrong proof", "late verification":
				suffix = ".verification.json"
			}
			path := filepath.Join(dir.Path(), prefix+suffix)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if os.WriteFile(path, original, 0600) != nil {
					t.Fatal("restore bucket fixture")
				}
			}()
			changed := bytes.Clone(original)
			switch suffix {
			case ".intent.json":
				var v growthInstanceIntent
				if json.Unmarshal(original, &v) != nil {
					t.Fatal("intent fixture")
				}
				switch fault {
				case "wrong request":
					v.Request.ResourceID = "dr-backup"
				case "wrong scope":
					v.Scope.Project = "another-project"
				case "stale dispatch":
					v.DispatchedAt = v.AuthorizedUntil
				}
				changed = growthSourceJSON(t, v)
			case ".verification.json":
				var v growthVerificationAttempt
				if json.Unmarshal(original, &v) != nil {
					t.Fatal("attempt fixture")
				}
				switch fault {
				case "unverified":
					v.Succeeded = false
				case "wrong proof":
					v.Evidence = []byte(`{}`)
				case "late verification":
					v.ObservedAt = now
				}
				changed = growthSourceJSON(t, v)
			case ".result.json":
				var v growthCreationResult
				if json.Unmarshal(original, &v) != nil {
					t.Fatal("result fixture")
				}
				switch fault {
				case "failed":
					v.TransportSucceeded = false
				case "foreign generation":
					v.Response = bytes.Replace(v.Response, []byte(`"generation":"123"`), []byte(`"generation":"124"`), 1)
				case "foreign project":
					v.Response = bytes.Replace(v.Response, []byte(`"projectNumber":"`+source.number+`"`), []byte(`"projectNumber":"999999999999"`), 1)
				}
				changed = growthSourceJSON(t, v)
			}
			if fault == "duplicate" {
				changed = append([]byte(`{"Schema":"DeploymentBackupStorageResultV1",`), original[1:]...)
			}
			if fault == "unknown" {
				changed = append([]byte(`{"Unknown":true,`), original[1:]...)
			}
			if fault == "missing" {
				if os.Remove(path) != nil {
					t.Fatal("remove fixture")
				}
			} else if bytes.Equal(changed, original) || os.WriteFile(path, changed, 0600) != nil {
				t.Fatal("unchanged fault fixture")
			}
			if source.unchanged() {
				t.Fatal("original bucket evidence omitted from custody")
			}
			// Use a new reader to exercise semantic validation as well as custody.
			fresh, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fresh.originalBackupBucket("backup"); err == nil {
				t.Fatal("invalid original bucket accepted")
			}
		})
	}
}

func TestDiskGrowthBackupHostBindingAllowsNATChange(t *testing.T) {
	completed := []byte(`{"Instance":{"id":"1001"},"Dependencies":{"NATIPs":{"allocation":"after"}}}`)
	historical := []byte(`{"Instance":{"id":"1001"},"Dependencies":{"NATIPs":{"allocation":"before"}}}`)
	if !growthBackupHostMatches(historical, completed) {
		t.Fatal("historical NAT allocation change rejected")
	}
	foreign := bytes.Replace(historical, []byte(`"1001"`), []byte(`"1002"`), 1)
	if growthBackupHostMatches(foreign, completed) {
		t.Fatal("changed original VM accepted")
	}
}
