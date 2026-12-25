// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func BenchmarkDeploymentPlanReview(b *testing.B) {
	request, _ := requestFixture(b)
	plan, err := Compile(request)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		review, err := plan.Review(request.Now)
		if err != nil || review.Validity != "current" {
			b.Fatal("valid review refused", err)
		}
	}
}

func TestSavedDeploymentReviewRoundTripAndExpiry(t *testing.T) {
	request, _ := requestFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	data := original.JSON()
	parsed, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	data[0] = '!'
	for _, test := range []struct {
		at    time.Time
		state string
	}{
		{request.Now.Add(-time.Nanosecond), "not-yet-valid"},
		{request.Now, "current"},
		{request.Now.Add(request.Configuration.PlanValidity()).Add(-time.Nanosecond), "current"},
		{request.Now.Add(request.Configuration.PlanValidity()), "expired"},
	} {
		review, err := parsed.Review(test.at)
		if err != nil || review.Validity != test.state || review.ApprovalReady || !bytes.Equal(review.Plan, original.JSON()) {
			t.Fatal("wrong review state", review.Validity, err)
		}
		review.Plan[0] = '!'
		review.Resources[0].Name = "replacement"
		review.Steps[1].After[0] = "replacement"
		review.Blockers[0] = "replacement"
	}
	if _, err := parsed.Review(time.Time{}); err == nil {
		t.Fatal("missing inspection clock accepted")
	}
	if _, err := (Plan{}).Review(request.Now); err == nil {
		t.Fatal("zero plan inspected")
	}
}

func rehashReview(t *testing.T, w planWire) []byte {
	t.Helper()
	w.DocumentSHA256 = ""
	data, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	w.DocumentSHA256 = hex.EncodeToString(hash[:])
	data, err = json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSavedDeploymentReviewRejectsRehashedUnsupportedChanges(t *testing.T) {
	request, _ := requestFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"workflow", "schema", "project", "environment", "account", "manifest hash", "inventory", "resource", "parent", "step", "order", "blockers", "executable", "storage", "time reversed", "long validity", "zero creation"} {
		t.Run(fault, func(t *testing.T) {
			var w planWire
			if json.Unmarshal(original.JSON(), &w) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "workflow":
				w.WorkflowID = "WF-TEST-01"
			case "schema":
				w.Schema = "ProvisioningPlanV3"
			case "project":
				w.Project = "other-project"
			case "environment":
				w.Environment = "other"
			case "account":
				w.Account = "operator\n@example.invalid"
			case "manifest hash":
				w.ManifestSHA256 = strings.Repeat("f", 64)
			case "inventory":
				w.InventoryRevision = "unknown"
			case "resource":
				w.Resources[0].Name = "other-bucket"
			case "parent":
				w.Resources[4].ParentID = "other-network"
			case "step":
				w.Steps[0].Action = "skip"
			case "order":
				w.Steps[0], w.Steps[1] = w.Steps[1], w.Steps[0]
			case "blockers":
				w.Blockers = []string{}
			case "executable":
				w.MutationReady = true
			case "storage":
				w.PBMStorage = json.RawMessage(`{"storage":{"type":"filesystem"}}`)
			case "time reversed":
				w.ExpiresAt = w.CreatedAt
			case "long validity":
				w.ExpiresAt = w.CreatedAt.Add(2 * time.Hour)
			case "zero creation":
				w.CreatedAt = time.Time{}
			}
			got, err := Parse(rehashReview(t, w))
			if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsupported rehashed document accepted")
			}
		})
	}
}

func TestSavedDeploymentReviewRejectsAmbiguousOrCorruptEncoding(t *testing.T) {
	request, _ := requestFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	data := original.JSON()
	for _, malformed := range [][]byte{
		nil, []byte(`null`), append(bytes.Clone(data), '\n'),
		append(bytes.Clone(data), []byte(`{}`)...),
		append([]byte(`{"workflowId":"WF-TEST-01",`), data[1:]...),
		append([]byte(`{"unknown":true,`), data[1:]...),
		bytes.Replace(data, []byte(`"workflowId"`), []byte(`"WorkflowId"`), 1),
		bytes.Replace(data, []byte(`"mutationReady":false`), []byte(`"mutationReady":null`), 1),
		bytes.Replace(data, []byte(`"manifestSha256":"`), []byte(`"manifestSha256":"f`), 1),
		bytes.Repeat([]byte(" "), MaxPlanBytes+1),
	} {
		if got, err := Parse(malformed); err == nil || len(got.JSON()) != 0 {
			t.Fatal("ambiguous or corrupt plan accepted")
		}
	}
}

func TestDeploymentReviewUsesCanonicalPolicySnapshot(t *testing.T) {
	request, seed := requestFixture(t)
	original := request.Configuration.Manifest()
	snapshot, err := config.BuildPolicySnapshot(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"unchanged", "policy", "capacity", "access", "identity", "machine"} {
		t.Run(field, func(t *testing.T) {
			var manifest map[string]any
			if json.Unmarshal(original.JSON(), &manifest) != nil {
				t.Fatal("fixture")
			}
			spec := manifest["spec"].(map[string]any)
			switch field {
			case "policy":
				spec["policy"].(map[string]any)["costCeilingUSDPerMonth"] = 301
			case "capacity":
				spec["capacity"].(map[string]any)["maxDataDiskGiB"] = 501
			case "access":
				spec["access"].(map[string]any)["defaultLeaseHours"] = 7
			case "identity":
				spec["gcp"].(map[string]any)["identity"].(map[string]any)["operatorServiceAccount"] = "other@example-project.iam.gserviceaccount.com"
			case "machine":
				spec["host"].(map[string]any)["machineType"] = "e2-standard-4"
			}
			raw, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			document, err := config.DecodeManifest(raw)
			if err != nil {
				t.Fatal(err)
			}
			configuration, err := config.ProvisioningConfigurationFromManifest(document)
			if err != nil {
				t.Fatal(err)
			}
			changed := request
			changed.Configuration = configuration
			currentSeed := seed
			currentSeed.Resources = prerequisiteIdentityResources(configuration)
			currentSeed.MachineTypes = append([]observation.MachineType(nil), seed.MachineTypes...)
			if field == "machine" {
				currentSeed.MachineTypes[0].Name = configuration.MachineType()
				currentSeed.MachineTypes[0].ProviderID = "projects/" + configuration.Project() + "/zones/" + configuration.Zone() + "/machineTypes/" + configuration.MachineType()
				currentSeed.MachineTypes[0].GuestCPUs = 4
				currentSeed.MachineTypes[0].MemoryMiB = 16384
			}
			changed.Inventory, err = observation.NewProvisioningInventory(currentSeed, configuration.Revision())
			if err != nil {
				t.Fatal(err)
			}
			plan, err := Compile(changed)
			if err != nil {
				t.Fatal(err)
			}
			expected, err := config.BuildPolicySnapshot(document)
			if err != nil {
				t.Fatal(err)
			}
			for _, at := range []time.Time{request.Now, request.Now.Add(24 * time.Hour)} {
				review, err := plan.Review(at)
				if err != nil || review.PolicySHA256 != expected.SHA256() || review.ApprovalReady {
					t.Fatal("policy review mismatch", err)
				}
				same := field == "unchanged" || field == "machine"
				if (review.PolicySHA256 == snapshot.SHA256()) != same {
					t.Fatal("wrong policy scope")
				}
			}
		})
	}
}

func TestPlanReviewSealRejectsChangedDocumentAndMetadata(t *testing.T) {
	request, _ := requestFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"unsealed", "document", "metadata", "borrowed metadata", "borrowed seal", "rehash deadline"} {
		t.Run(fault, func(t *testing.T) {
			plan, err := Parse(original.JSON())
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "unsealed":
				plan = Plan{encoded: plan.JSON()}
			case "document":
				plan.encoded[0] = '!'
			case "metadata":
				plan.reviewMetadata[0] = '!'
			case "borrowed metadata":
				plan.reviewMetadata = []byte(`{"PolicySHA256":"other","NetworkPermissions":[],"MonthlyCostCeilingMicros":1,"EnforceCostCeiling":false}`)
			case "borrowed seal":
				other := request
				other.Now = request.Now.Add(time.Second)
				changed, err := Compile(other)
				if err != nil {
					t.Fatal(err)
				}
				plan.reviewSeal = changed.reviewSeal
			case "rehash deadline":
				var wire planWire
				if json.Unmarshal(plan.JSON(), &wire) != nil {
					t.Fatal("fixture")
				}
				wire.ExpiresAt = wire.ExpiresAt.Add(time.Hour)
				plan.encoded = rehashReview(t, wire)
			}
			if _, err := plan.Review(request.Now); err == nil {
				t.Fatal("changed or unvalidated review accepted", fault)
			}
			if _, err := original.Review(request.Now); err != nil {
				t.Fatal("import mutation affected original", err)
			}
		})
	}
	first, err := original.Review(request.Now)
	if err != nil || len(first.NetworkPermissions) == 0 {
		t.Fatal("fixture permissions", err)
	}
	before, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	first.NetworkPermissions[0].ResourceID = "changed"
	first.NetworkPermissions[0].Targets = nil
	first.NetworkPermissions = nil
	first.PolicySHA256 = "changed"
	first.MonthlyCostCeilingMicros = 0
	first.EnforceCostCeiling = !first.EnforceCostCeiling
	first.Plan[0] = '!'
	again, err := original.Review(request.Now)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(again)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("returned review changed subsequent inspection", err)
	}
}

func TestDeploymentReviewRequiresAttachedHostResourceReads(t *testing.T) {
	request, _ := requestFixture(t)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(plan.JSON())
	if err != nil {
		t.Fatal(err)
	}
	c := request.Configuration
	want := []PermissionTarget{
		{"compute.instances.get", "instance", c.Project(), c.Zone(), c.Instance(), "instance"},
		{"compute.disks.get", "boot-disk", c.Project(), c.Zone(), c.Instance() + "-boot", "disk"},
		{"compute.disks.get", "data-disk", c.Project(), c.Zone(), c.DataDisk(), "disk"},
		{"storage.buckets.get", "control", c.Project(), "global", c.ControlBucket(), "bucket"},
		{"storage.objects.get", "environment-lock", c.Project(), "global", c.ControlBucket() + "/locks/" + c.Environment() + ".json", "object"},
	}
	for _, candidate := range []Plan{plan, parsed} {
		view, err := candidate.Review(request.Now)
		if err != nil {
			t.Fatal(err)
		}
		if view.HostResourceReads.Principal != "serviceAccount:"+c.HostServiceAccount() || view.HostResourceReads.Principal == "user:"+request.Account || !reflect.DeepEqual(view.HostResourceReads.Targets, want) || view.ApprovalReady {
			t.Fatal("host identity reads missing, misattributed or treated as authorization", view.HostResourceReads)
		}
		view.HostResourceReads.Principal = "user:" + request.Account
		view.HostResourceReads.Targets[0].Name = "another-instance"
		again, err := candidate.Review(request.Now)
		if err != nil || again.HostResourceReads.Principal != "serviceAccount:"+c.HostServiceAccount() || !reflect.DeepEqual(again.HostResourceReads.Targets, want) {
			t.Fatal("detached host requirements altered the sealed plan", err)
		}
	}
}
