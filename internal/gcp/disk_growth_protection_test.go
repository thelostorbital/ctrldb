// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthRecoveryProtection(t *testing.T, s *diskGrowthSource) BackupConfigurationRequest {
	t.Helper()
	tags := growthRecoveryTags(t, s)
	writers := growthRecoveryWriters(t, s)
	var plan struct{ Manifest json.RawMessage }
	if json.Unmarshal(s.plan.JSON(), &plan) != nil {
		t.Fatal("plan")
	}
	doc, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	at := approvedAt(s.approval).Add(time.Minute)
	requests, err := s.plan.BackupStorageRequests(at)
	if err != nil {
		t.Fatal(err)
	}
	var r BackupConfigurationRequest
	for _, kind := range []string{"backup", "dr-backup"} {
		bucket := growthRecoveryBucket(t, s, kind)
		class, value, writer := BackupHome, tags.Home, writers.Home
		if kind == "dr-backup" {
			class, value, writer = BackupDR, tags.DR, writers.DR
		}
		var request provision.ResourceCreationRequest
		for _, v := range requests {
			if v.ResourceID == kind+"-deny" {
				request = v
			}
		}
		var body provision.BackupDenyBody
		if json.Unmarshal(request.Body, &body) != nil {
			t.Fatal("deny request")
		}
		deny := BackupDenyRequest{Configuration: c, Class: class, ProjectNumber: s.number, TagKeyID: tags.Key, TagValueID: value, Writer: writer, PolicyID: body.PolicyID}
		policy, err := RenderBackupDenyPolicy(deny)
		if err != nil {
			t.Fatal(err)
		}
		uid := "original-" + kind + "-policy"
		parent := "//storage.googleapis.com/projects/_/buckets/" + bucket.Identity.Name
		observed := BackupDenyObservation{Name: policy.Name(), UID: uid, Etag: "fictional-policy", CreatedAt: at, UpdatedAt: at, ObservedAt: at.Add(time.Second), PolicySHA256: policy.PolicySHA256(), BindingSHA256: policy.BindingSHA256(), Tags: BackupTagObservation{KeyID: tags.Key, ValueID: value, KeyEtag: "key-etag", ValueEtag: "value-etag", BindingName: "tagBindings/" + url.PathEscape(parent) + "/" + value, Parent: parent, Location: bucket.Identity.Location, SHA256: strings.Repeat("b", 64)}}
		id := "11111111-1111-4111-8111-111111111111"
		target := sdkBackupStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project, Kind: kind + "-deny", RequestID: id, Parent: "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + s.number + "/denypolicies", PolicyID: body.PolicyID, Body: policy.JSON()}
		prepared := growthBackupPreparation{"DeploymentBackupStoragePreparationV1", target, s.completion.Dependencies, json.RawMessage(`{}`), at.Add(30 * time.Second)}
		intent := growthInstanceIntent{Schema: "DeploymentBackupStorageIntentV1", Scope: s.approval.Scope(), Request: request, RequestID: id, DispatchedAt: at, AuthorizedUntil: at.Add(30 * time.Second), Ownership: growthSourceOwner(t, s.approval, at.Add(-time.Millisecond)), Preparation: growthSourceJSON(t, prepared), ParentCreation: json.RawMessage(`{}`), PriorCreationSHA256: strings.Repeat("a", 64)}
		prefix := "deployment-" + kind + "-deny-" + s.approval.Scope().OperationID + "-" + kind + "-deny"
		growthSourceWrite(t, s.directory, prefix+".intent.json", intent)
		growthSourceWrite(t, s.directory, prefix+".result.json", growthCreationResult{"DeploymentBackupStorageResultV1", id, []byte(`{"name":"operations/example","done":true}`), true, at.Add(time.Second)})
		proof := growthSourceJSON(t, growthBackupProof{"DeploymentBackupStorageVerifiedV1", id, growthSourceJSON(t, observed), s.completion.Dependencies, at.Add(2 * time.Second)})
		growthSourceWrite(t, s.directory, prefix+".verification.json", growthVerificationAttempt{"DeploymentBackupStorageVerificationAttemptV1", id, proof, true, at.Add(3 * time.Second)})
		growthSourceWrite(t, s.directory, prefix+".verified.json", growthCreationVerified{"DeploymentBackupStorageVerifiedV1", id, proof, growthSourceOwner(t, s.approval, at.Add(time.Second))})
		if kind == "backup" {
			r.Home, r.HomeBucket, r.HomePolicyUID = deny, bucket, uid
		} else {
			r.DR, r.DRBucket, r.DRPolicyUID = deny, bucket, uid
		}
	}
	return r
}

func TestDiskGrowthOriginalBackupConfiguration(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	want := growthRecoveryProtection(t, source)
	got, err := source.originalBackupConfiguration()
	if err != nil {
		t.Fatal("original protection", err)
	}
	a, err := backupConfigurationRequestBinding(want)
	if err != nil {
		t.Fatal(err)
	}
	b, err := backupConfigurationRequestBinding(got)
	if err != nil || a != b || got.Home.Writer != want.Home.Writer || got.DR.Writer != want.DR.Writer {
		t.Fatal("changed protection identity", err)
	}
	for _, fault := range []string{"name", "uid", "shared uid", "hash", "binding hash", "old policy", "future policy", "future observation", "tag key", "tag value", "tag parent", "tag binding", "location", "tag digest", "target body", "target parent", "expired preparation", "failed", "missing", "unknown", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			prefix := "deployment-dr-backup-deny-" + approval.Scope().OperationID + "-dr-backup-deny"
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
			var proof growthBackupProof
			var observed BackupDenyObservation
			if json.Unmarshal(originals[prefix+".intent.json"], &intent) != nil || json.Unmarshal(originals[prefix+".result.json"], &result) != nil || json.Unmarshal(originals[prefix+".verification.json"], &attempt) != nil || json.Unmarshal(originals[prefix+".verified.json"], &verified) != nil || json.Unmarshal(verified.Proof, &proof) != nil || json.Unmarshal(proof.Result, &observed) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "name":
				observed.Name = "policies/foreign"
			case "uid":
				observed.UID = ""
			case "shared uid":
				observed.UID = want.HomePolicyUID
			case "hash":
				observed.PolicySHA256 = strings.Repeat("c", 64)
			case "binding hash":
				observed.BindingSHA256 = strings.Repeat("c", 64)
			case "old policy":
				observed.CreatedAt = intent.DispatchedAt.Add(-6 * time.Minute)
			case "future policy":
				observed.UpdatedAt = now
			case "future observation":
				observed.ObservedAt = now
			case "tag key":
				observed.Tags.KeyID = "tagKeys/7002"
			case "tag value":
				observed.Tags.ValueID = "tagValues/8001"
			case "tag parent":
				observed.Tags.Parent = "foreign"
			case "tag binding":
				observed.Tags.BindingName = "foreign"
			case "location":
				observed.Tags.Location = want.HomeBucket.Identity.Location
			case "tag digest":
				observed.Tags.SHA256 = ""
			case "target body", "target parent", "expired preparation":
				var p growthBackupPreparation
				if json.Unmarshal(intent.Preparation, &p) != nil {
					t.Fatal("fixture")
				}
				switch fault {
				case "target body":
					p.Target.Body = json.RawMessage(`{}`)
				case "target parent":
					p.Target.Parent = "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F999/denypolicies"
				case "expired preparation":
					p.ValidUntil = proof.ObservedAt
				}
				intent.Preparation = growthSourceJSON(t, p)
			case "failed":
				result.TransportSucceeded = false
			}
			proof.Result = growthSourceJSON(t, observed)
			if fault == "unknown" {
				proof.Result = append([]byte(`{"Unknown":true,`), proof.Result[1:]...)
			}
			if fault == "duplicate" {
				proof.Result = append([]byte(`{"UID":"replacement",`), proof.Result[1:]...)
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
				t.Fatal("changed protection retained custody")
			}
			fresh, e := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = fresh.originalBackupConfiguration(); e == nil {
				t.Fatal("invalid original protection accepted")
			}
		})
	}
	var absent *diskGrowthSource
	if _, err := absent.originalBackupConfiguration(); err == nil {
		t.Fatal("nil source")
	}
}

func TestDiskGrowthProtectionFreshAccessAndCustody(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	want := growthRecoveryProtection(t, source)
	binding, err := backupConfigurationRequestBinding(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "access error", "foreign account", "foreign request", "stale observation", "future observation", "expired access", "corrupt access", "clock regression", "expiry during read", "canceled", "custody", "missing original"} {
		t.Run(fault, func(t *testing.T) {
			fresh, e := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			read := func(ctx context.Context, account string, r BackupConfigurationRequest) (BackupAccessObservation, error) {
				calls++
				got, e := backupConfigurationRequestBinding(r)
				if e != nil || got != binding || account != source.inputs.Account || ctx.Err() != nil {
					t.Fatal("wrong original request")
				}
				raw := []byte(`{"fixture":"access-observation"}`)
				access := BackupAccessObservation{data: raw, hash: backupHash(raw), requestSHA256: binding, account: account, observedAt: now, validUntil: now.Add(20 * time.Second)}
				switch fault {
				case "access error":
					return BackupAccessObservation{}, errors.New("denied")
				case "foreign account":
					access.account = "foreign@example.invalid"
				case "foreign request":
					access.requestSHA256 = strings.Repeat("c", 64)
				case "stale observation":
					access.observedAt = now.Add(-time.Second)
				case "future observation":
					access.observedAt = now.Add(time.Second)
				case "expired access":
					access.validUntil = now
				case "corrupt access":
					access.hash = strings.Repeat("c", 64)
				case "clock regression":
					at = now.Add(-time.Second)
				case "expiry during read":
					at = now.Add(time.Minute)
				case "canceled":
					cancel()
				case "custody":
					name := "deployment-backup-deny-" + approval.Scope().OperationID + "-backup-deny.verified.json"
					path := filepath.Join(dir.Path(), name)
					original, e := os.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					t.Cleanup(func() {
						if os.WriteFile(path, original, 0600) != nil {
							t.Error("restore")
						}
					})
					if os.WriteFile(path, []byte(`{}`), 0600) != nil {
						t.Fatal("corrupt")
					}
				}
				return access, nil
			}
			if fault == "missing original" {
				path := filepath.Join(dir.Path(), "deployment-backup-deny-"+approval.Scope().OperationID+"-backup-deny.verified.json")
				original, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() {
					if os.WriteFile(path, original, 0600) != nil {
						t.Error("restore")
					}
				})
				if os.Remove(path) != nil {
					t.Fatal("remove")
				}
			}
			got, e := observeGrowthProtection(ctx, fresh, func() time.Time { return at }, time.Minute, read)
			wantCalls := 1
			if fault == "missing original" {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatal("unexpected access evaluation", calls, e)
			}
			if fault == "none" {
				files, _ := json.Marshal(fresh.files)
				if e != nil || got.SourceSHA256 != backupHash(files) || got.RequestSHA256 != binding || got.ObservedAt != now || got.ValidUntil != now.Add(20*time.Second) || !got.Access.MatchesConfiguration(want, source.inputs.Account, now) {
					t.Fatal("fresh protection binding", e)
				}
			} else if e == nil || got.SourceSHA256 != "" {
				t.Fatal("invalid access accepted")
			}
		})
	}
}
