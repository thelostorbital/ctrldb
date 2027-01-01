// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/bootreview"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func planningCLIObserver(t *testing.T, collision bool, off ...string) ProvisioningObserver {
	t.Helper()
	return provisioningObserverFunc(func(_ context.Context, r gcp.ProvisioningReadRequest) (observation.ProvisioningInventory, error) {
		c := r.Configuration
		provider := func(s string) string { return "projects/" + c.Project() + "/" + s }
		seed := observation.Seed{Account: r.Account, Project: c.Project(), Region: c.Region(), Zone: c.Zone(), ObservedAt: fixedNow, ValidUntil: fixedNow.Add(time.Minute), Schemas: observation.ProvisioningSchemas(), Exhaustive: true,
			Regions:      []observation.Region{{Name: c.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("regions/" + c.Region())}},
			Zones:        []observation.Zone{{Name: c.Zone(), Region: c.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("zones/" + c.Zone())}},
			MachineTypes: []observation.MachineType{{Name: c.MachineType(), Zone: c.Zone(), GuestCPUs: 2, MemoryMiB: 4096, ProviderID: provider("zones/" + c.Zone() + "/machineTypes/" + c.MachineType())}},
		}
		for _, name := range observation.ProvisioningInventoryAPIs() {
			state := observation.APIEnabled
			if slices.Contains(off, name) {
				state = observation.APIDisabled
			}
			seed.APIs = append(seed.APIs, observation.APIService{Name: name, State: state})
		}
		accounts, _ := provision.PrerequisiteServiceAccounts(c)
		for i, account := range accounts {
			seed.Resources = append(seed.Resources, observation.Resource{Kind: observation.ResourceServiceAccount, Name: account, Project: c.Project(), Location: "global", ProviderID: provider("serviceAccounts/" + account), ImmutableID: fmt.Sprintf("1%020d", i)})
		}
		if collision {
			seed.Resources = append(seed.Resources, observation.Resource{Kind: observation.ResourceInstance, Name: c.Instance(), Project: c.Project(), Location: c.Zone(), ProviderID: provider("zones/" + c.Zone() + "/instances/" + c.Instance())})
		}
		result, err := observation.NewProvisioningInventory(seed, c.Revision())
		if err != nil {
			t.Fatal(err)
		}
		return result, nil
	})
}

func TestProvisioningPlanCreatesPrivateReviewAndNeverOverwrites(t *testing.T) {
	manifest := provisioningCLIManifest(t)
	path := filepath.Join(t.TempDir(), "plan.json")
	providers := Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}
	args := []string{"provision", "plan", "--manifest", manifest, "--account", fixtureAccount, "--plan-out", path, "--json"}
	result := runCLI(t, providers, fixedNow, args...)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("plan is not private", err)
	}
	var output map[string]any
	if json.Unmarshal(data, &output) != nil || output["schema"] != "ProvisioningPlanV2" || output["mutationReady"] != false {
		t.Fatal("plan hides incomplete execution")
	}
	if output["bootImage"] == nil || output["evidenceExpiresAt"] != fixedNow.Add(30*time.Second).Format(time.RFC3339) {
		t.Fatal("image identity or expiry missing")
	}
	if _, err := provision.Parse(data); err != nil {
		t.Fatal("pinned plan cannot be read", err)
	}
	changed := strings.Replace(string(data), `"id":"12345"`, `"id":"12346"`, 1)
	if _, err := provision.Parse([]byte(changed)); err == nil {
		t.Fatal("image changed without invalidating plan hash")
	}
	result = runCLI(t, providers, fixedNow, args...)
	after, err := os.ReadFile(path)
	if result.code != ExitError || err != nil || string(after) != string(data) {
		t.Fatal("existing review was overwritten", result, err)
	}
}

func TestProvisioningPlanWritesNothingForExistingTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, true), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
	if result.code != ExitPreconditionFailed {
		t.Fatal(result)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("rejected target produced a plan")
	}
}

// Apply creates its first bucket before it turns on any service, so a plan for
// a project where a needed service is off could never be applied.
func TestProvisioningPlanNamesServicesThatAreOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false, "storage.googleapis.com", "secretmanager.googleapis.com"), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
	if result.code != ExitPreconditionFailed || !strings.Contains(result.stderr, "gcloud services enable secretmanager.googleapis.com storage.googleapis.com --project=") {
		t.Fatal(result)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a plan that cannot be applied was written")
	}
}

type planningImageObserver struct{}
type planningImageEvidence struct {
	request  gcp.BootImageRequest
	document []byte
}

func (e planningImageEvidence) JSON() []byte { return append([]byte(nil), e.document...) }
func (e planningImageEvidence) SourceJSON() []byte {
	policy, _ := json.Marshal(bootreview.TrustedImagePolicyDocument{Schema: "TrustedImagePolicyV1", Account: e.request.Account, Project: e.request.Project, Publisher: e.request.ImageProject, ObservedAt: fixedNow, ValidUntil: fixedNow.Add(30 * time.Second), EffectivePolicy: json.RawMessage(`{"constraint":"constraints/compute.trustedImageProjects","listPolicy":{"allValues":"ALLOW"}}`)})
	source, _ := json.Marshal(bootreview.PublicBootSourceDocument{Schema: "PublicBootSourceV1", Account: e.request.Account, Project: e.request.Project, ImageProject: e.request.ImageProject, Family: e.request.Family, Image: e.JSON(), EffectivePolicy: policy, ObservedAt: fixedNow, ValidUntil: fixedNow.Add(30 * time.Second)})
	return source
}
func (e planningImageEvidence) FreshFor(r gcp.BootImageRequest, now time.Time) bool {
	return r == e.request && !now.Before(fixedNow) && now.Before(fixedNow.Add(30*time.Second))
}
func (planningImageObserver) ObserveBootImage(_ context.Context, r gcp.BootImageRequest) (BootImageEvidence, error) {
	image := struct {
		ID                string              `json:"id"`
		Name              string              `json:"name"`
		SelfLink          string              `json:"selfLink"`
		Family            string              `json:"family"`
		CreationTimestamp time.Time           `json:"creationTimestamp"`
		Status            string              `json:"status"`
		Architecture      string              `json:"architecture"`
		DiskSizeGb        string              `json:"diskSizeGb"`
		GuestOsFeatures   []map[string]string `json:"guestOsFeatures"`
	}{"12345", "example-image-v1", "https://www.googleapis.com/compute/v1/projects/" + r.ImageProject + "/global/images/example-image-v1", r.Family, fixedNow.Add(-time.Hour), "READY", "X86_64", "10", []map[string]string{{"type": "UEFI_COMPATIBLE"}}}
	raw, err := json.Marshal(image)
	if err != nil {
		return nil, err
	}
	document, err := json.Marshal(struct {
		Schema       string          `json:"schema"`
		ImageProject string          `json:"imageProject"`
		Image        json.RawMessage `json:"image"`
		ObservedAt   time.Time       `json:"observedAt"`
		ValidUntil   time.Time       `json:"validUntil"`
	}{"BootImagePinV1", r.ImageProject, raw, fixedNow, fixedNow.Add(30 * time.Second)})
	return planningImageEvidence{r, document}, err
}

type imageObserverFunc func(context.Context, gcp.BootImageRequest) (BootImageEvidence, error)

func (f imageObserverFunc) ObserveBootImage(ctx context.Context, r gcp.BootImageRequest) (BootImageEvidence, error) {
	return f(ctx, r)
}
func TestProvisioningPlanRefusesUnverifiedBootImage(t *testing.T) {
	for _, fault := range []string{"provider failure", "empty evidence", "wrong target", "invalid document"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "plan.json")
			observer := imageObserverFunc(func(ctx context.Context, r gcp.BootImageRequest) (BootImageEvidence, error) {
				if fault == "provider failure" {
					return nil, errors.New("synthetic read failure")
				}
				if fault == "empty evidence" {
					return nil, nil
				}
				value, err := (planningImageObserver{}).ObserveBootImage(ctx, r)
				if err != nil {
					return nil, err
				}
				image := value.(planningImageEvidence)
				if fault == "wrong target" {
					image.request.Project = "foreign-project"
				}
				if fault == "invalid document" {
					image.document = []byte(`{"schema":"BootImagePinV1"}`)
				}
				return image, nil
			})
			result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: observer, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
			if result.code == ExitOK {
				t.Fatal("unverified image produced plan")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("failed image check wrote artifact")
			}
		})
	}
}

type planningSourceEvidence struct {
	planningImageEvidence
	source []byte
}

func (e planningSourceEvidence) SourceJSON() []byte { return append([]byte(nil), e.source...) }
func TestProvisioningPlanBindsPublicSourceAndShortestWindow(t *testing.T) {
	for _, fault := range []string{"valid", "missing", "foreign policy", "denied", "long window"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "plan.json")
			observer := imageObserverFunc(func(ctx context.Context, r gcp.BootImageRequest) (BootImageEvidence, error) {
				value, err := (planningImageObserver{}).ObserveBootImage(ctx, r)
				if err != nil {
					return nil, err
				}
				image := value.(planningImageEvidence)
				var source bootreview.PublicBootSourceDocument
				_ = json.Unmarshal(image.SourceJSON(), &source)
				source.ValidUntil = fixedNow.Add(15 * time.Second)
				var policy bootreview.TrustedImagePolicyDocument
				_ = json.Unmarshal(source.EffectivePolicy, &policy)
				switch fault {
				case "foreign policy":
					policy.Project = "other-project"
				case "denied":
					policy.EffectivePolicy = json.RawMessage(strings.Replace(string(policy.EffectivePolicy), "ALLOW", "DENY", 1))
				case "long window":
					source.ValidUntil = fixedNow.Add(time.Minute)
				}
				source.EffectivePolicy, _ = json.Marshal(policy)
				raw, _ := json.Marshal(source)
				if fault == "missing" {
					raw = nil
				}
				return planningSourceEvidence{image, raw}, nil
			})
			result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: observer, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
			data, readErr := os.ReadFile(path)
			if fault != "valid" {
				if result.code == ExitOK || !os.IsNotExist(readErr) {
					t.Fatal("invalid public source produced saved plan", result)
				}
				return
			}
			if result.code != ExitOK || readErr != nil {
				t.Fatal("source-bound plan failed", result, readErr)
			}
			var wire struct {
				PublicBootSource  json.RawMessage `json:"publicBootSource"`
				EvidenceExpiresAt time.Time       `json:"evidenceExpiresAt"`
			}
			if json.Unmarshal(data, &wire) != nil || len(wire.PublicBootSource) == 0 || !wire.EvidenceExpiresAt.Equal(fixedNow.Add(15*time.Second)) {
				t.Fatal("source evidence or minimum expiry lost")
			}
			if _, err := provision.Parse(data); err != nil {
				t.Fatal("saved source-bound plan does not parse", err)
			}
		})
	}
}
