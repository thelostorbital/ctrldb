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

func TestGuardedControlAccessBindsGuardAndExplicitDeletionDenial(t *testing.T) {
	for _, fault := range []string{"none", "guard replacement", "guard etag", "project deletion allowed", "bucket missing allow only", "unknown denial", "wrong guard scope", "missing custody"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a, original, bucket := deploymentControlAccessFixture(t)
			guard := deletionGuardFixture(t)
			_, probes, err := deploymentControlTarget(a, original, fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			probes = append(probes, deploymentControlDeletionProbes(guard, original)...)
			var rows []backupAccessSDKFixture
			for _, p := range probes {
				target := sdkIAMContextTarget{Account: a.Scope().Account, Project: a.Scope().Project, ProjectNumber: guard.ProjectNumber, Probe: p.Probe}
				response := iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				if p.Expectation == backupAccessDenied {
					response = iamContextFixture(t, target, "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				}
				if fault == "project deletion allowed" && p.Probe.Permission == "resourcemanager.projects.delete" {
					response = iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				}
				if fault == "bucket missing allow only" && p.Probe.Permission == "storage.buckets.delete" {
					response = iamContextFixture(t, target, "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				}
				if fault == "unknown denial" && p.Probe.Permission == "storage.buckets.delete" {
					response = iamContextFixture(t, target, "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_UNKNOWN_INFO", "PAB_ACCESS_STATE_ALLOWED")
				}
				rows = append(rows, backupAccessSDKFixture{target, response})
			}
			installBackupAccessSDK(t, c, sdk, rows, guard)
			scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+original.Identity.Name, string(backupBucketJSON(t, bucket)), 0)
			first, second := string(guard.Original), string(guard.Original)
			if fault == "guard replacement" {
				second = strings.Replace(second, "original-policy-uid", "replacement-policy-uid", 1)
			}
			if fault == "guard etag" {
				second = strings.Replace(second, "YWJj", "ZGVm", 1)
			}
			scriptResponseSequence(t, sdk, "iam_policies_get_"+guard.PolicyID, first, second)
			if fault == "wrong guard scope" {
				guard.Project = "foreign-project"
			}
			before := len(commandLog(t, sdk))
			var got deploymentControlAccess
			if fault == "missing custody" {
				got, err = c.observeCreatedGuardedControlAccess(context.Background(), a, control.DeploymentControlBucketCreationEvidence{}, guard)
			} else {
				got, err = c.observeGuardedDeploymentControlAccess(context.Background(), a, original, guard)
			}
			if (err == nil) != (fault == "none") {
				t.Fatal(fault, err)
			}
			if fault == "none" {
				if !got.guardedFor(a, original, guard, fixedClock()) || got.guardedFor(a, original, guard, got.validUntil) || got.guardedFor(a, original, guard, fixedClock().Add(-time.Second)) {
					t.Fatal("guard scope or expiry escaped")
				}
				unguarded := got
				unguarded.guardSHA256 = ""
				if unguarded.guardedFor(a, original, guard, fixedClock()) {
					t.Fatal("readback-only access became protected authority")
				}
				altered := guard
				altered.Original = []byte(strings.Replace(first, "YWJj", "ZGVm", 1))
				if got.guardedFor(a, original, altered, fixedClock()) {
					t.Fatal("different guard admitted")
				}
				// Every Troubleshooter decision and the direct Storage check run
				// once, between the guard- and identity-bracketed bucket reads.
				calls := commandLog(t, sdk)[before:]
				order := providerReadOrder(calls)
				if strings.Count(order, "G") != 2 || strings.Count(order, "B") != 2 || strings.Count(order, "C") != len(probes)+1 || !guardedAccessOrder.MatchString(order) || lockPermissionReads(c) != 1 {
					t.Fatal("expected two guard reads, identity-bracketed bucket reads, one permission matrix and one direct Storage check", order, calls)
				}
			} else if len(got.JSON()) != 0 || got.guardSHA256 != "" {
				t.Fatal("partial protection evidence escaped")
			}
			calls := commandLog(t, sdk)[before:]
			if (fault == "wrong guard scope" || fault == "missing custody") && len(calls) != 0 {
				t.Fatal("invalid input dispatched")
			}
			for _, call := range calls {
				for _, verb := range []string{" create ", " update ", " delete ", " set-iam-policy "} {
					if strings.Contains(call, verb) {
						t.Fatal("read-only admission mutated provider")
					}
				}
			}
		})
	}
}
