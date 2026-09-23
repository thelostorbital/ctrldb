// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func provisioningReadRequest(t *testing.T) ProvisioningReadRequest {
	t.Helper()
	content, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(content), "    target: three-member", "    target: single-member", 1)
	text = strings.Replace(text, "    subnet: ctrldb-staging\n", "    subnet: ctrldb-staging\n    networkProvisioning: {cidr: 10.20.0.0/24, router: ctrldb-staging-router, nat: ctrldb-staging-nat}\n", 1)
	document, err := config.DecodeManifest([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	target, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		t.Fatal(err)
	}
	return ProvisioningReadRequest{Account: "operator@example.invalid", Configuration: target}
}

func TestReadProvisioningUsesClosedInventoryWithoutDeferredServices(t *testing.T) {
	client, sdk := testReadClient(t, "valid", 5*time.Second)
	request := provisioningReadRequest(t)
	inventory, err := client.ObserveProvisioning(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if inventory.ManifestSHA256() != request.Configuration.Revision() || !inventory.FreshAt(fixedClock()) || inventory.Project() != request.Configuration.Project() {
		t.Fatal("inventory lost target or freshness")
	}
	if absent, err := inventory.ProvesAbsenceAt(observation.ResourceRunJob, "anything", fixedClock()); absent || err == nil {
		t.Fatal("invented deferred absence proof")
	}
	commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"run jobs", "scheduler jobs", "snapshots", "resource-policies", " create ", " update ", " delete "} {
		if strings.Contains(string(commands), forbidden) {
			t.Fatal("discovery invoked deferred source or mutation", forbidden)
		}
	}
	for _, required := range []string{"compute instances list", "compute disks list", "storage buckets list", "secrets list", "iam service-accounts list", "iam roles list --show-deleted"} {
		if !strings.Contains(string(commands), required) {
			t.Fatal("missing inventory source", required)
		}
	}
}

func TestLatestStableSDKCompletesProvisioningInventory(t *testing.T) {
	const version = "586.0.0"
	client, _ := testReadClient(t, "supported-version-"+version, 5*time.Second)
	request := provisioningReadRequest(t)
	inventory, err := client.ObserveProvisioning(context.Background(), request)
	if err != nil {
		t.Fatalf("Cloud SDK %s provisioning inventory: %v", version, err)
	}
	if !inventory.FreshAt(fixedClock()) || inventory.GcloudVersion() != version ||
		inventory.ManifestSHA256() != request.Configuration.Revision() {
		t.Fatalf("Cloud SDK %s returned stale, incorrectly versioned, or foreign inventory", version)
	}
}

func TestReadProvisioningRejectsPartialForeignAndExpiredEvidence(t *testing.T) {
	for _, fault := range []string{"missing-page", "partial-success-diagnostic", "cross-project", "cross-account", "unsupported-version", "expired", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			scenario := fault
			if fault == "expired" || fault == "cancelled" {
				scenario = "valid"
			}
			client, sdk := testReadClient(t, scenario, 5*time.Second)
			request := provisioningReadRequest(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancelled" {
				cancel()
			}
			if fault == "expired" {
				calls := 0
				client.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					return fixedClock().Add(6 * time.Minute)
				}
			}
			inventory, err := client.ObserveProvisioning(ctx, request)
			if err == nil || inventory.Revision() != "" {
				t.Fatal("invalid evidence returned successful inventory")
			}
			if fault == "cancelled" {
				if _, err := os.Stat(filepath.Join(sdk, "commands.log")); !os.IsNotExist(err) {
					t.Fatal("canceled request dispatched provider process")
				}
			}
		})
	}
}
