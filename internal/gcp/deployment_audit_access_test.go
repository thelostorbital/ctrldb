// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestAuditOwnerAccessRequiresOriginalBucketAndExactObject(t *testing.T) {
	_, _, a, s, _ := auditCreationRecordFixture(t)
	object := "operations/" + a.Scope().Environment + "/" + a.Scope().OperationID + "/deployment/owner.json"
	at := fixedClock().Add(4 * time.Second)
	profile, probes, err := auditOwnerAccessTarget(a, s, object, at)
	if err != nil || profile.ResourceID != "audit" || len(probes) != 3 {
		t.Fatal("audit permission target", err)
	}
	for i, p := range probes {
		if p.Expectation != backupAccessGranted || p.Probe.Principal != a.Scope().Account {
			t.Fatal("wrong actor or expectation")
		}
		if i > 0 && (p.Probe.ResourceName != "projects/_/buckets/"+s.original.Identity.Name+"/objects/"+object || p.Probe.Permission == "storage.objects.delete") {
			t.Fatal("broadened object permission")
		}
	}
	for _, fault := range []string{"object", "account", "bucket", "incarnation", "response", "expired", "future-creation", "approval"} {
		t.Run(fault, func(t *testing.T) {
			candidate := s
			approval := a
			name := object
			now := at
			switch fault {
			case "object":
				name = "operations/foreign/op-1111111111111111/deployment/owner.json"
			case "account":
				candidate.target.Account = "foreign@example.invalid"
			case "bucket":
				candidate.original.Identity.Name = "other-synthetic-bucket"
			case "incarnation":
				candidate.original.Generation++
			case "response":
				candidate.response = []byte(`{}`)
			case "expired":
				now = a.ValidUntil()
			case "future-creation":
				now = s.dispatchedAt
			case "approval":
				approval = control.DeploymentApproval{}
			}
			if _, _, err := auditOwnerAccessTarget(approval, candidate, name, now); err == nil {
				t.Fatal("invalid target accepted")
			}
		})
	}
}

func TestGuardedAuditOwnerAccessBracketsPermissionsAndRefusesDrift(t *testing.T) {
	for _, fault := range []string{"none", "guard replacement", "bucket replacement", "object mismatch", "missing deny", "unknown boundary", "identity drift", "expires during read", "clock regression", "expired before read", "canceled", "wrong guard"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a, s, _ := auditCreationRecordFixture(t)
			guard := deletionGuardFixture(t)
			started := c.clock()
			c.evidenceTTL = 30 * time.Second
			object := "operations/" + a.Scope().Environment + "/" + a.Scope().OperationID + "/deployment/owner.json"
			content := []byte(`{"syntheticOwner":true}`)
			_, probes, err := auditOwnerAccessTarget(a, s, object, started)
			if err != nil {
				t.Fatal(err)
			}
			probes = append(probes, deploymentControlDeletionProbes(guard, s.original)...)
			var rows []backupAccessSDKFixture
			for i, p := range probes {
				target := sdkIAMContextTarget{Account: a.Scope().Account, Project: a.Scope().Project, ProjectNumber: guard.ProjectNumber, Probe: p.Probe}
				response := iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				if i >= 3 {
					response = iamContextFixture(t, target, "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				}
				if fault == "object mismatch" && i == 2 {
					response = strings.ReplaceAll(response, object, "operations/foreign/owner.json")
				}
				if fault == "missing deny" && i == 4 {
					response = iamContextFixture(t, target, "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				}
				if fault == "unknown boundary" && i == 2 {
					response = iamContextFixture(t, target, "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_UNKNOWN_INFO")
				}
				rows = append(rows, backupAccessSDKFixture{target, response})
			}
			installBackupAccessSDK(t, c, sdk, rows, guard)
			secondGuard := string(guard.Original)
			if fault == "guard replacement" {
				secondGuard = strings.Replace(secondGuard, "original-policy-uid", "replacement-policy-uid", 1)
			}
			scriptResponseSequence(t, sdk, "iam_policies_get_"+guard.PolicyID, string(guard.Original), secondGuard)
			secondBucket := string(s.response)
			if fault == "bucket replacement" {
				secondBucket = strings.ReplaceAll(secondBucket, "1234567890123456", "1234567890123457")
			}
			scriptResponseSequence(t, sdk, "storage_buckets_describe_gs:__"+s.original.Identity.Name, string(s.response), secondBucket)
			if fault == "identity drift" {
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			if fault == "wrong guard" {
				guard.Project = "foreign-project"
			}
			if fault == "expires during read" || fault == "clock regression" {
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls > 4 {
						if fault == "clock regression" {
							return started.Add(-time.Second)
						}
						return started.Add(time.Minute)
					}
					return started
				}
			}
			if fault == "expired before read" {
				c.clock = func() time.Time { return started.Add(time.Minute) }
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			before := len(commandLog(t, sdk))
			got, err := c.observeDeploymentAuditOwnerAccess(ctx, a, s, object, content, guard, started)
			if (err == nil) != (fault == "none") {
				t.Fatal(fault, err)
			}
			if fault == "none" {
				if !got.freshFor(a, s.original, object, content, guard, started) || got.freshFor(a, s.original, object, content, guard, got.validUntil) || got.freshFor(a, s.original, object, content, guard, started.Add(-time.Second)) {
					t.Fatal("expiry binding")
				}
				if got.freshFor(a, s.original, object, []byte(`{}`), guard, started) || got.freshFor(a, s.original, "other", content, guard, started) {
					t.Fatal("owner substitution")
				}
				other := s.original
				other.Generation++
				if got.freshFor(a, other, object, content, guard, started) {
					t.Fatal("bucket substitution")
				}
				changedGuard := guard
				changedGuard.Original = []byte(strings.Replace(string(guard.Original), "YWJj", "ZGVm", 1))
				if got.freshFor(a, s.original, object, content, changedGuard, started) {
					t.Fatal("guard substitution")
				}
				saved := string(got.JSON())
				got.JSON()[0] = '!'
				if string(got.JSON()) != saved {
					t.Fatal("mutable receipt")
				}
				guard.Original[0] = '!'
				if string(got.guard.Original) == string(guard.Original) {
					t.Fatal("guard aliased caller bytes")
				}
			} else if len(got.JSON()) != 0 || got.guardSHA256 != "" {
				t.Fatal("partial observation escaped")
			}
			calls := commandLog(t, sdk)[before:]
			if (fault == "canceled" || fault == "wrong guard" || fault == "expired before read") && len(calls) != 0 {
				t.Fatal("invalid input contacted provider")
			}
			joined := strings.Join(calls, "\n")
			// The official clients verify the identity before each call; every
			// Troubleshooter decision runs once between the guarded bucket reads.
			order := providerReadOrder(calls)
			if fault == "none" && (strings.Count(order, "G") != 2 || strings.Count(order, "C") != len(probes) || strings.Count(order, "B") != 2 || !guardedAccessOrder.MatchString(order)) {
				t.Fatal("missing observation brackets", order, joined)
			}
			for _, verb := range []string{" create ", " update ", " delete ", " cp ", " set-iam-policy "} {
				if strings.Contains(joined, verb) {
					t.Fatal("read-only check mutated provider")
				}
			}
		})
	}
}

func TestCreatedAuditOwnerAccessRejectsMissingCustodyBeforeProvider(t *testing.T) {
	c, sdk, a, _, _ := auditCreationRecordFixture(t)
	before := len(commandLog(t, sdk))
	got, err := c.observeCreatedAuditOwnerAccess(context.Background(), a, control.DeploymentAuditBucketCreationEvidence{}, []byte(`{"Schema":"DeploymentAuditOwnerIntentV1"}`), deletionGuardFixture(t))
	if err == nil || len(got.JSON()) != 0 || len(commandLog(t, sdk)) != before {
		t.Fatal("missing creation custody reached provider")
	}
}
