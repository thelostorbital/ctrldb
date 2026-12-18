// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"errors"
	"slices"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestCompensationPermissionCatalogueIsClosedAndExact(t *testing.T) {
	t.Parallel()
	cases := map[bootstrap.IntentKind][]string{
		bootstrap.IntentAuditBootstrap: {"storage.buckets.delete", "storage.buckets.get", "storage.objects.delete", "storage.objects.get", "storage.objects.list"},
		bootstrap.IntentControlBucket:  {"storage.buckets.delete", "storage.buckets.get", "storage.objects.list"},
		bootstrap.IntentBucketIAM:      {"storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy"},
		bootstrap.IntentControlPrefix:  {"storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy"},
		bootstrap.IntentNetwork:        {"compute.firewalls.list", "compute.globalOperations.get", "compute.globalOperations.list", "compute.networks.delete", "compute.networks.list", "compute.routers.list", "compute.routes.list", "compute.subnetworks.list"},
		bootstrap.IntentSubnet:         {"compute.addresses.list", "compute.forwardingRules.list", "compute.instances.list", "compute.regionOperations.get", "compute.regionOperations.list", "compute.routers.list", "compute.routes.list", "compute.subnetworks.delete", "compute.subnetworks.list"},
		bootstrap.IntentNAT:            {"compute.routers.delete", "compute.routers.get", "compute.routers.list", "compute.routers.update"},
		bootstrap.IntentFirewall:       {"compute.firewalls.delete", "compute.firewalls.list", "compute.globalOperations.get", "compute.globalOperations.list", "compute.instances.list"},
		bootstrap.IntentIdentities: {
			"iam.roles.delete", "iam.roles.get", "iam.roles.update", "iam.serviceAccounts.delete",
			"iam.serviceAccounts.get", "iam.serviceAccounts.setIamPolicy",
			"resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy",
		},
		bootstrap.IntentNightlyWipe: {"cloudscheduler.jobs.delete", "cloudscheduler.jobs.get", "run.jobs.delete", "run.jobs.get"},
	}
	for kind, expected := range cases {
		intent := intentByKind(t, kind)
		actual, err := compensationPermissions(intent)
		permissions := make([]string, 0)
		for _, requirement := range actual {
			if requirement.StepID != intent.StepID || requirement.Principal != testAccount ||
				requirement.ResourceID == "" || requirement.FullResourceName == "" ||
				requirement.ResourceName == "" || requirement.ResourceType == "" || requirement.ResourceService == "" {
				t.Fatalf("compensationPermissions(%s) contains an unscoped tuple: %#v", kind, requirement)
			}
			if !slices.Contains(permissions, requirement.Permission) {
				permissions = append(permissions, requirement.Permission)
			}
		}
		slices.Sort(permissions)
		if err != nil || !slices.Equal(permissions, expected) {
			t.Fatalf("compensationPermissions(%s) names = %v, %v; want %v", kind, permissions, err, expected)
		}
	}
	for _, kind := range []bootstrap.IntentKind{
		bootstrap.IntentSeedControl, bootstrap.IntentAuditRetention, bootstrap.IntentIsolationGate, bootstrap.IntentKind("unknown"),
	} {
		if _, err := compensationPermissions(bootstrap.StepIntent{Kind: kind}); !errors.Is(err, ErrPermissionRevalidation) {
			t.Fatalf("compensationPermissions(%s) = %v", kind, err)
		}
	}
}

func intentByKind(t *testing.T, kind bootstrap.IntentKind) bootstrap.StepIntent {
	t.Helper()
	for _, intent := range fixturePlan(t).Intents() {
		if intent.Kind == kind {
			return intent
		}
	}
	t.Fatalf("fixture plan has no intent kind %s", kind)
	return bootstrap.StepIntent{}
}
