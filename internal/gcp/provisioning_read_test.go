// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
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
	for _, required := range []string{"compute instances list", "compute disks list", "storage buckets list", "secrets list", "iam service-accounts list", "iam roles list"} {
		if !strings.Contains(string(commands), required) {
			t.Fatal("missing inventory source", required)
		}
	}
	// Deleted custom roles still reserve their IDs: the role inventory must
	// include them. Every inventory request is a read.
	deletedRoles := false
	for _, sent := range client.googleIdentity.base.(*gcloudEmulation).sent() {
		if sent.Method != http.MethodGet && !strings.HasSuffix(sent.URL.Path, ":getIamPolicy") {
			t.Fatal("discovery sent a mutation", sent.Method, sent.URL.Path)
		}
		if sent.URL.Host == "iam.googleapis.com" && strings.HasSuffix(sent.URL.Path, "/roles") && sent.URL.Query().Get("showDeleted") == "true" {
			deletedRoles = true
		}
	}
	if !deletedRoles {
		t.Fatal("missing inventory source iam roles list with deleted roles")
	}
}

// scriptProvisioningSDKVersion makes the locally discovered Cloud SDK
// runtime (gcloud info) report version; the inventory's SDK version is that
// discovery's.
func scriptProvisioningSDKVersion(t *testing.T, client *ReadClient, sdk, version string) {
	t.Helper()
	info, err := json.Marshal(map[string]any{"basic": map[string]string{"python_location": filepath.Join(t.TempDir(), "python"), "version": version},
		"installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(client.boundary.resolvedExecutable))}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "info", string(info), 0)
}

func TestLatestStableSDKCompletesProvisioningInventory(t *testing.T) {
	const version = "586.0.0"
	client, sdk := testReadClient(t, "supported-version-"+version, 5*time.Second)
	scriptProvisioningSDKVersion(t, client, sdk, version)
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
	for _, fault := range []string{"missing-page", "partial-success", "cross-project", "cross-account", "unsupported-version", "expired", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			scenario := fault
			if fault == "expired" || fault == "cancelled" || fault == "partial-success" || fault == "unsupported-version" {
				scenario = "valid"
			}
			client, sdk := testReadClient(t, scenario, 5*time.Second)
			request := provisioningReadRequest(t)
			switch fault {
			case "partial-success":
				// The instance inventory reports an unreachable zone: the
				// listing is incomplete and must not yield an inventory.
				emulation := client.googleIdentity.base
				client.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					res, err := emulation.RoundTrip(req)
					if err != nil || req.URL.Host != "compute.googleapis.com" || !strings.HasSuffix(req.URL.Path, "/aggregated/instances") || res.StatusCode != http.StatusOK {
						return res, err
					}
					var page map[string]any
					raw, err := io.ReadAll(res.Body)
					_ = res.Body.Close()
					if err != nil || json.Unmarshal(raw, &page) != nil {
						t.Error("instance inventory fixture", err)
						return nil, errors.New("instance inventory fixture")
					}
					page["unreachables"] = []any{"zones/us-east1-b"}
					raw, _ = json.Marshal(page)
					res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
					return res, nil
				})
			case "unsupported-version":
				// The Cloud SDK runtime discovered locally reports a release
				// outside the supported set.
				scriptProvisioningSDKVersion(t, client, sdk, "561.0.0")
			}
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
