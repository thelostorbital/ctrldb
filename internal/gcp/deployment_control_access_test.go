// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func deploymentControlAccessFixture(t *testing.T) (*ReadClient, string, control.DeploymentApproval, control.BucketDescriptor, map[string]any) {
	t.Helper()
	c, sdk, request, _ := publicBootSourceClient(t)
	source, err := c.ObservePublicBootSource(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	plan := plannedSourceFixture(t, source)
	review, err := plan.Review(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareDeploymentApproval(plan, "op-1111111111111111", review.Account, review.Project, review.DocumentSHA256, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := plan.StorageProfiles(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var original control.BucketDescriptor
	for _, p := range profiles {
		if p.ResourceID == "control" {
			original = control.BucketDescriptor{Identity: control.BucketIdentity{Name: p.Name, Project: p.Project, Location: p.Location}, Generation: 1234567890123456, TimeCreated: fixedClock().Add(-time.Minute)}
		}
	}
	_, _, wire := backupBucketFixture(t, BackupHome)
	wire["name"] = original.Identity.Name
	wire["location"] = strings.ToUpper(original.Identity.Location)
	wire["projectNumber"] = "123456789"
	wire["timeCreated"] = original.TimeCreated.Format(time.RFC3339Nano)
	wire["updated"] = original.TimeCreated.Add(time.Second).Format(time.RFC3339Nano)
	wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "2592000", "effectiveTime": original.TimeCreated.Format(time.RFC3339Nano)}
	wire["versioning"] = map[string]any{"enabled": true}
	creation, err := plan.ControlBucketRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Labels map[string]string `json:"labels"`
	}
	if json.Unmarshal(creation.Body, &body) != nil {
		t.Fatal("creation labels")
	}
	wire["labels"] = body.Labels
	return c, sdk, a, original, wire
}

func TestDeploymentControlBucketRejectsUnsafeProfile(t *testing.T) {
	_, _, a, original, wire := deploymentControlAccessFixture(t)
	profile, _, err := deploymentControlTarget(a, original, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		t.Fatal(err)
	}
	creation, err := plan.ControlBucketRequest(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	baseline := backupBucketJSON(t, wire)
	if _, err := compareDeploymentControlBucket(baseline, profile, original, creation, "123456789", fixedClock()); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"replacement", "creation time", "project", "location", "public", "uniform", "alias", "versioning", "soft delete", "future", "retention", "hold", "billing", "lifecycle", "kms", "hns", "autoclass", "deleted", "unknown", "duplicate", "null", "labels"} {
		t.Run(fault, func(t *testing.T) {
			var w map[string]any
			if json.Unmarshal(baseline, &w) != nil {
				t.Fatal("fixture")
			}
			iam := w["iamConfiguration"].(map[string]any)
			switch fault {
			case "replacement":
				w["generation"] = "1234567890123457"
			case "creation time":
				w["timeCreated"] = fixedClock().Add(-2 * time.Minute).Format(time.RFC3339Nano)
			case "project":
				w["projectNumber"] = "987654321"
			case "location":
				w["location"] = "EU"
			case "public":
				iam["publicAccessPrevention"] = "inherited"
			case "uniform":
				iam["uniformBucketLevelAccess"] = map[string]any{"enabled": false}
			case "alias":
				iam["bucketPolicyOnly"] = map[string]any{"enabled": false}
			case "versioning":
				delete(w, "versioning")
			case "soft delete":
				w["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "604800"}
			case "future":
				w["updated"] = fixedClock().Add(time.Second).Format(time.RFC3339Nano)
			case "retention":
				w["retentionPolicy"] = map[string]any{"retentionPeriod": "31536000", "isLocked": true}
			case "hold":
				w["defaultEventBasedHold"] = true
			case "billing":
				w["billing"] = map[string]any{"requesterPays": true}
			case "lifecycle":
				w["lifecycle"] = map[string]any{"rule": []any{map[string]any{"action": map[string]any{"type": "Delete"}}}}
			case "kms":
				w["encryption"] = map[string]any{"defaultKmsKeyName": "fictional-key"}
			case "hns":
				w["hierarchicalNamespace"] = map[string]any{"enabled": true}
			case "autoclass":
				w["autoclass"] = map[string]any{"enabled": true}
			case "deleted":
				w["softDeleteTime"] = fixedClock().Format(time.RFC3339Nano)
			case "labels":
				w["labels"] = map[string]string{"ctrldb-review": "foreign"}
			case "unknown":
				w["unexpected"] = true
			case "null":
				w["retentionPolicy"] = nil
			}
			raw := backupBucketJSON(t, w)
			if fault == "duplicate" {
				raw = append([]byte(`{"name":"other",`), raw[1:]...)
			}
			if _, err := compareDeploymentControlBucket(raw, profile, original, creation, "123456789", fixedClock()); err == nil {
				t.Fatal("unsafe bucket accepted")
			}
		})
	}
}

func TestDeploymentControlAccessUsesExactLockAndOriginalBucket(t *testing.T) {
	for _, fault := range []string{"none", "denied create", "denied delete", "unknown boundary", "missing boundary", "wrong object", "replacement after IAM", "metadata drift", "identity drift", "provider failure", "expired", "expires during IAM", "clock regression", "canceled", "missing approval", "wrong original"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a, original, w := deploymentControlAccessFixture(t)
			c.evidenceTTL = 30 * time.Second
			_, probes, err := deploymentControlTarget(a, original, fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			common := commandContext{account: a.Scope().Account, project: a.Scope().Project, projectNumber: "123456789"}
			lock, _ := control.LockObjectName(a.Scope().Environment)
			if len(probes) != 3 {
				t.Fatal("permission set")
			}
			var rows []backupAccessSDKFixture
			for i, probe := range probes {
				if i > 0 && probe.Probe.ResourceName != "projects/_/buckets/"+original.Identity.Name+"/objects/"+lock.String() {
					t.Fatal("broadened context")
				}
				target := sdkIAMContextTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber, Probe: probe.Probe}
				response := iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				if i == 2 {
					switch fault {
					case "denied create":
						response = iamContextFixture(t, target, "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
					case "unknown boundary":
						response = iamContextFixture(t, target, "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_UNKNOWN_INFO")
					case "missing boundary":
						response = strings.ReplaceAll(response, `,"boundary":"PAB_ACCESS_STATE_ALLOWED"`, "")
					case "wrong object":
						response = strings.ReplaceAll(response, lock.String(), "locks/foreign.json")
					}
				}
				rows = append(rows, backupAccessSDKFixture{target, response})
			}
			python := installBackupAccessSDK(t, c, sdk, rows)
			if fault == "denied delete" {
				data, err := os.ReadFile(python)
				if err != nil {
					t.Fatal(err)
				}
				data = []byte(strings.Replace(string(data), `["storage.objects.delete"]`, `[]`, 1))
				if err := os.WriteFile(python, data, 0700); err != nil {
					t.Fatal(err)
				}
			}
			key := "storage_buckets_describe_gs:__" + original.Identity.Name
			raw := string(backupBucketJSON(t, w))
			scriptResponse(t, sdk, key, raw, 0)
			switch fault {
			case "replacement after IAM":
				w["generation"] = "1234567890123457"
				scriptResponseSequence(t, sdk, key, raw, string(backupBucketJSON(t, w)))
			case "metadata drift":
				w["metageneration"] = "4"
				scriptResponseSequence(t, sdk, key, raw, string(backupBucketJSON(t, w)))
			case "identity drift":
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			case "provider failure":
				scriptResponse(t, sdk, key, "SYNTHETIC_SECRET", 1)
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			case "expires during IAM", "clock regression":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls > 4 {
						if fault == "clock regression" {
							return fixedClock().Add(-time.Second)
						}
						return fixedClock().Add(time.Minute)
					}
					return fixedClock()
				}
			case "missing approval":
				a = control.DeploymentApproval{}
			case "wrong original":
				original.Identity.Project = "foreign-project"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			count := len(commandLog(t, sdk))
			got, err := c.observeDeploymentControlAccess(ctx, a, original)
			if fault == "none" {
				if err != nil || !got.freshFor(a, original, fixedClock()) {
					t.Fatal("control access", err, commandLog(t, sdk)[count:])
				}
				other := original
				other.Generation++
				if got.freshFor(a, other, fixedClock()) || got.freshFor(a, original, got.validUntil) || got.freshFor(a, original, fixedClock().Add(-time.Second)) || got.freshFor(control.DeploymentApproval{}, original, fixedClock()) {
					t.Fatal("scope escaped")
				}
				var evidence struct {
					Schema               string
					LockDeletePermission controlDeletePermission
					Rows                 []struct{ Probe IAMProbe }
				}
				if json.Unmarshal(got.JSON(), &evidence) != nil || evidence.Schema != "DeploymentControlAccessV2" || evidence.LockDeletePermission.Target.Environment != a.Scope().Environment || evidence.LockDeletePermission.Target.Bucket != original.Identity.Name || len(evidence.LockDeletePermission.Response.Permissions) != 1 || evidence.LockDeletePermission.Response.Permissions[0] != "storage.objects.delete" {
					t.Fatal("direct permission evidence lost")
				}
				for _, row := range evidence.Rows {
					if row.Probe.Permission == "storage.objects.delete" {
						t.Fatal("Storage evidence mislabeled as Troubleshooter")
					}
				}
				saved := string(got.JSON())
				got.JSON()[0] = '!'
				if string(got.JSON()) != saved {
					t.Fatal("mutable receipt")
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("invalid admission accepted", fault)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider output leaked")
			}
			calls := commandLog(t, sdk)[count:]
			if fault == "none" {
				// The official clients verify the identity before each call;
				// the bracket is the order of the provider reads.
				joined := strings.Join(calls, "\n")
				order := providerReadOrder(calls)
				if strings.Count(joined, "info --format=") > 1 || strings.Count(order, "C") != len(probes)+1 || strings.Count(order, "B") != 2 || !unguardedAccessOrder.MatchString(order) || lockPermissionReads(c) != 1 {
					t.Fatal("expected at most one runtime discovery, identity-bracketed original bucket reads around one IAM matrix and one direct Storage permission read", order, calls)
				}
			}
			if (fault == "expired" || fault == "canceled" || fault == "missing approval" || fault == "wrong original") && len(calls) != 0 {
				t.Fatal("invalid input dispatched")
			}
			for _, call := range calls {
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") || strings.Contains(call, " cp ") {
					t.Fatal("read mutated provider")
				}
			}
		})
	}
}

// providerReadOrder reduces an access observation's fixture command log to
// its provider reads: I identity (project read), B original bucket metadata,
// G deletion guard, C one fixture permission program call (Troubleshooter
// decision or the direct lock-object permission test); ? anything else. The
// local runtime discovery and account listing are not provider reads.
func providerReadOrder(calls []string) string {
	var order strings.Builder
	for _, call := range calls {
		switch {
		case strings.HasPrefix(call, "info "), strings.HasPrefix(call, "auth list"):
		case strings.HasPrefix(call, "projects describe "):
			order.WriteByte('I')
		case strings.HasPrefix(call, "storage buckets describe "):
			order.WriteByte('B')
		case strings.HasPrefix(call, "iam policies get "):
			order.WriteByte('G')
		case call == "sdk-context":
			order.WriteByte('C')
		default:
			order.WriteByte('?')
		}
	}
	return order.String()
}

// Identity first and last; every permission read lies between the two
// original bucket reads; a guarded observation reads the guard with the
// first and the last identity.
var (
	unguardedAccessOrder = regexp.MustCompile(`^I+B[IC]*C[IC]*BI+$`)
	guardedAccessOrder   = regexp.MustCompile(`^I+GI*B[IC]*C[IC]*BI+G$`)
)

// lockPermissionReads counts the exact lock-object permission tests a client
// sent through its emulated official clients.
func lockPermissionReads(c *ReadClient) int {
	e, ok := c.googleIdentity.base.(*gcloudEmulation)
	if !ok {
		return -1
	}
	n := 0
	for _, r := range e.sent() {
		if lockPermissionPath.MatchString(r.URL.Path) {
			n++
		}
	}
	return n
}
