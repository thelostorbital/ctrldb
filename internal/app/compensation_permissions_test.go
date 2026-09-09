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
		bootstrap.IntentLockRoundTrip:  {"storage.objects.get", "storage.objects.update"},
		bootstrap.IntentNetwork:        {"compute.networks.delete", "compute.networks.list"},
		bootstrap.IntentSubnet:         {"compute.subnetworks.delete", "compute.subnetworks.list"},
		bootstrap.IntentNAT:            {"compute.routers.delete", "compute.routers.get", "compute.routers.list", "compute.routers.update"},
		bootstrap.IntentFirewall:       {"compute.firewalls.delete", "compute.firewalls.list"},
		bootstrap.IntentIdentities: {
			"iam.roles.delete", "iam.roles.get", "iam.roles.update", "iam.serviceAccounts.delete",
			"iam.serviceAccounts.get", "iam.serviceAccounts.setIamPolicy",
			"resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy",
		},
		bootstrap.IntentNightlyWipe: {"cloudscheduler.jobs.delete", "cloudscheduler.jobs.get", "run.jobs.delete", "run.jobs.get"},
	}
	for kind, expected := range cases {
		actual, err := compensationPermissions(bootstrap.StepIntent{Kind: kind})
		if err != nil || !slices.Equal(actual, expected) {
			t.Fatalf("compensationPermissions(%s) = %v, %v; want %v", kind, actual, err, expected)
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
