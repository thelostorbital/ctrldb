// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestProvisioningShowIsOfflineAndReportsSavedValidity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	planBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if json.Unmarshal(planBytes, &saved) != nil {
		t.Fatal("saved plan")
	}
	document, err := config.DecodeManifest(saved.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	hostConfig, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := config.BuildPolicySnapshot(document)
	if err != nil {
		t.Fatal(err)
	}
	wantReads := []provision.PermissionTarget{
		{Permission: "compute.instances.get", ResourceID: "instance", Project: hostConfig.Project(), Location: hostConfig.Zone(), Name: hostConfig.Instance(), Kind: "instance"},
		{Permission: "compute.disks.get", ResourceID: "boot-disk", Project: hostConfig.Project(), Location: hostConfig.Zone(), Name: hostConfig.Instance() + "-boot", Kind: "disk"},
		{Permission: "compute.disks.get", ResourceID: "data-disk", Project: hostConfig.Project(), Location: hostConfig.Zone(), Name: hostConfig.DataDisk(), Kind: "disk"},
		{Permission: "storage.buckets.get", ResourceID: "control", Project: hostConfig.Project(), Location: "global", Name: hostConfig.ControlBucket(), Kind: "bucket"},
		{Permission: "storage.objects.get", ResourceID: "environment-lock", Project: hostConfig.Project(), Location: "global", Name: hostConfig.ControlBucket() + "/locks/" + hostConfig.Environment() + ".json", Kind: "object"},
	}
	offline := Providers{Provisioning: provisioningObserverFunc(func(context.Context, gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
		t.Fatal("inspection contacted provider")
		return observation.ProvisioningInventory{}, nil
	})}
	for _, test := range []struct {
		at       time.Time
		state    string
		evidence string
	}{{fixedNow, "current", "current"}, {fixedNow.Add(time.Minute), "current", "expired"}, {fixedNow.Add(time.Hour), "expired", "expired"}, {fixedNow.Add(-time.Second), "not-yet-valid", "not-yet-valid"}} {
		result = runCLI(t, offline, test.at, "provision", "show", "--plan", path, "--json")
		var review provision.Review
		if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &review) != nil || review.Validity != test.state || review.EvidenceValidity != test.evidence || review.ApprovalReady || review.MonthlyCostCeilingMicros != 300000000 || !review.EnforceCostCeiling || review.DocumentSHA256 == "" || review.PolicySHA256 != policy.SHA256() || review.BootImage == nil || review.BootImage.Image.ID != "12345" {
			t.Fatal("incorrect review", result)
		}
		if review.HostResourceReads.Principal != "serviceAccount:"+hostConfig.HostServiceAccount() || !reflect.DeepEqual(review.HostResourceReads.Targets, wantReads) {
			t.Fatal("host read requirements missing from JSON", result)
		}
	}
	result = runCLI(t, offline, fixedNow, "provision", "show", "--plan", path)
	if result.code != ExitOK || !strings.Contains(result.stdout, "Proposed policy SHA-256: "+policy.SHA256()+"; stored approval not verified") || !strings.Contains(result.stdout, "numeric ID 12345") || !strings.Contains(result.stdout, "ceiling USD 300.000000/month; enforce=true; deployment estimate unavailable") || !strings.Contains(result.stdout, "Execution unavailable") || !strings.Contains(result.stdout, "Resource instance:") || !strings.Contains(result.stdout, "Step backup-and-pitr:") || !strings.Contains(result.stdout, "Blocked:") {
		t.Fatal(result)
	}
	for _, expected := range []string{
		"Required host read for serviceAccount:" + hostConfig.HostServiceAccount() + ": compute.instances.get on instance " + hostConfig.Project() + "/" + hostConfig.Instance(),
		"compute.disks.get on disk " + hostConfig.Project() + "/" + hostConfig.Instance() + "-boot",
		"compute.disks.get on disk " + hostConfig.Project() + "/" + hostConfig.DataDisk(),
		"storage.buckets.get on bucket " + hostConfig.Project() + "/" + hostConfig.ControlBucket(),
		"storage.objects.get on object " + hostConfig.Project() + "/" + hostConfig.ControlBucket() + "/locks/" + hostConfig.Environment() + ".json",
	} {
		if !strings.Contains(result.stdout, expected) {
			t.Fatal("host read requirement missing from text", result)
		}
	}
	result = runCLI(t, offline, time.Time{}, "provision", "show", "--plan", path)
	if result.code != ExitPreconditionFailed || result.stdout != "" {
		t.Fatal("missing clock accepted", result)
	}
}

func TestProvisioningShowRejectsCorruptionAndInvalidArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(path, []byte(`{"schema":"ProvisioningPlanV1","mutationReady":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	result := runCLI(t, Providers{}, fixedNow, "provision", "show", "--plan", path, "--json")
	if result.code != ExitPreconditionFailed || result.stdout != "" {
		t.Fatal("corrupt artifact displayed", result)
	}
	for _, args := range [][]string{{"provision", "show"}, {"provision", "show", "--plan", path, "extra"}, {"provision", "show", "--plan", path, "--account", fixtureAccount}} {
		if got := runCLI(t, Providers{}, fixedNow, args...); got.code != ExitUsage {
			t.Fatal(got)
		}
	}
}
