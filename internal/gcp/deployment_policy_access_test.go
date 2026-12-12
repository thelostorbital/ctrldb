// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func installPolicyAccessSDK(t *testing.T, c *ReadClient, sdk string, a control.DeploymentApproval, original control.BucketDescriptor, fault string, guards ...deploymentDeletionGuardRequest) {
	t.Helper()
	_, probes, err := deploymentPolicyAccessTarget(a, original, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var rows []backupAccessSDKFixture
	for i, probe := range probes {
		target := sdkIAMContextTarget{Account: a.Scope().Account, Project: a.Scope().Project, ProjectNumber: "123456789", Probe: probe.Probe}
		response := iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		if fault == "denied-"+strconv.Itoa(i) {
			response = iamContextFixture(t, target, "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		}
		if i == len(probes)-1 {
			switch fault {
			case "unknown-boundary":
				response = iamContextFixture(t, target, "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_UNKNOWN_INFO")
			case "wrong-object":
				response = strings.ReplaceAll(response, "cost-ceiling.json", "foreign.json")
			}
		}
		rows = append(rows, backupAccessSDKFixture{target, response})
	}
	installBackupAccessSDK(t, c, sdk, rows, guards...)
}

func TestDeploymentPolicyAccessTargetsOnlyExactInitialSeeds(t *testing.T) {
	_, _, a, original, _ := deploymentControlAccessFixture(t)
	_, probes, err := deploymentPolicyAccessTarget(a, original, fixedClock())
	if err != nil || len(probes) != 5 {
		t.Fatal("permission matrix", err)
	}
	bucket := "projects/_/buckets/" + original.Identity.Name
	names := []string{bucket, bucket + "/objects/policy/" + a.Scope().Environment + "/manifest-approved.json", bucket + "/objects/policy/" + a.Scope().Environment + "/manifest-approved.json", bucket + "/objects/policy/" + a.Scope().Environment + "/cost-ceiling.json", bucket + "/objects/policy/" + a.Scope().Environment + "/cost-ceiling.json"}
	permissions := []string{"storage.buckets.get", "storage.objects.get", "storage.objects.create", "storage.objects.get", "storage.objects.create"}
	for i, probe := range probes {
		kind := "storage.googleapis.com/Object"
		if i == 0 {
			kind = "storage.googleapis.com/Bucket"
		}
		want := IAMProbe{StepID: "deployment-policy-seeds", Principal: a.Scope().Account, Permission: permissions[i], FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: names[i], ResourceType: kind, ResourceService: "storage.googleapis.com"}
		if probe.Probe != want || probe.Expectation != backupAccessGranted {
			t.Fatal("broadened or wrong permission context")
		}
	}
}

func TestDeploymentPolicyAccessRequiresAllPermissionsAndOriginalBucket(t *testing.T) {
	for _, fault := range []string{"none", "denied-0", "denied-1", "denied-2", "denied-3", "denied-4", "unknown-boundary", "wrong-object", "bucket-replaced", "identity-drift", "expired", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a, original, wire := deploymentControlAccessFixture(t)
			installPolicyAccessSDK(t, c, sdk, a, original, fault)
			key := "storage_buckets_describe_gs:__" + original.Identity.Name
			raw := string(backupBucketJSON(t, wire))
			scriptResponse(t, sdk, key, raw, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "bucket-replaced":
				wire["generation"] = "1234567890123457"
				scriptResponseSequence(t, sdk, key, raw, string(backupBucketJSON(t, wire)))
			case "identity-drift":
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			case "canceled":
				cancel()
			}
			before := len(commandLog(t, sdk))
			got, err := c.observeDeploymentPolicyAccess(ctx, a, original)
			if fault == "none" {
				if err != nil || !got.freshFor(a, original, fixedClock()) {
					t.Fatal("policy access", err)
				}
				foreign := original
				foreign.Generation++
				if got.freshFor(a, foreign, fixedClock()) || got.freshFor(a, original, got.validUntil) {
					t.Fatal("scope or expiry escaped")
				}
				var receipt struct {
					Schema string
					Rows   []struct {
						Probe    IAMProbe
						Decision backupAccessDecision
					}
				}
				if json.Unmarshal(got.JSON(), &receipt) != nil || receipt.Schema != "DeploymentPolicySeedAccessV1" || len(receipt.Rows) != 5 {
					t.Fatal("missing permission evidence")
				}
				data := got.JSON()
				data[0] = '!'
				if !json.Valid(got.JSON()) {
					t.Fatal("mutable receipt")
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsafe policy access accepted", fault)
			}
			calls := commandLog(t, sdk)[before:]
			if (fault == "expired" || fault == "canceled") && len(calls) != 0 {
				t.Fatal("rejected context reached provider")
			}
			for _, call := range calls {
				for _, verb := range []string{" create ", " delete ", " update ", " cp "} {
					if strings.Contains(call, verb) {
						t.Fatal("access inspection mutated provider")
					}
				}
			}
		})
	}
}
