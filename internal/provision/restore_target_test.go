// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestRestoreTargetIsIsolatedAndOperationScoped(t *testing.T) {
	r, _ := requestFixture(t)
	source := r.Configuration
	target, err := DeriveRestoreTarget(source, "op-1a2b3c4d5e6f7a8b")
	if err != nil {
		t.Fatal(err)
	}
	c := target.Configuration
	var spec struct {
		Spec struct {
			GCP struct {
				Subnet string `json:"subnet"`
			} `json:"gcp"`
			PBM struct {
				Prefix       string `json:"prefix"`
				Verification struct {
					Network struct {
						Subnet string `json:"subnet"`
						CIDR   string `json:"cidr"`
					} `json:"network"`
				} `json:"verification"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(source.Manifest().JSON(), &spec) != nil {
		t.Fatal("source projection")
	}
	v := spec.Spec.PBM.Verification.Network
	if c.Subnet() != v.Subnet || c.NetworkCIDR() != v.CIDR || c.Network() != source.Network() || c.Project() != source.Project() || c.Zone() != source.Zone() || c.Environment() != source.Environment() {
		t.Fatal("target not placed in the source's restore subnet", c.Subnet(), c.NetworkCIDR())
	}
	for _, name := range []string{target.Instance, target.DataDisk, target.Address, target.BootDisk} {
		if !strings.Contains(name, "-rst1a2b3c4d-") || name == source.Instance() || len(name) > 63 {
			t.Fatal("target name not operation-scoped", name)
		}
	}
	account, _, _ := strings.Cut(target.ServiceAccount, "@")
	if c.HostServiceAccount() != target.ServiceAccount || c.HostServiceAccount() == source.HostServiceAccount() || len(account) > 30 || !strings.Contains(account, "rst-1a2b3c4d") {
		t.Fatal("target identity", target.ServiceAccount)
	}
	if c.Instance() == source.Instance() || c.DataDisk() == source.DataDisk() || c.AddressName() == source.AddressName() || c.PrivateAddress() == source.PrivateAddress() {
		t.Fatal("target reuses a source resource")
	}
	if target.Prefix != spec.Spec.PBM.Prefix || !strings.HasSuffix(target.Bucket, "-ctrldb-rst1a2b3c4d") {
		t.Fatal("copy bucket", target.Bucket, target.Prefix)
	}
	var pbm struct {
		Spec struct {
			PBM struct {
				Bucket string `json:"bucket"`
				Prefix string `json:"prefix"`
				PITR   struct {
					Enabled bool `json:"enabled"`
				} `json:"pitr"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &pbm) != nil || pbm.Spec.PBM.PITR.Enabled || pbm.Spec.PBM.Bucket != target.Bucket || pbm.Spec.PBM.Prefix != target.Prefix {
		t.Fatal("target PBM storage must be the copy with PITR slicing off")
	}
	again, err := DeriveRestoreTarget(source, "op-1a2b3c4d5e6f7a8b")
	if err != nil || again.Configuration.Revision() != c.Revision() {
		t.Fatal("derivation is not deterministic")
	}
	other, err := DeriveRestoreTarget(source, "op-ffffffff00000000")
	if err != nil || other.Instance == target.Instance || other.Bucket == target.Bucket || other.ServiceAccount == target.ServiceAccount {
		t.Fatal("operations share target names")
	}
	for _, op := range []string{"", "op-123", "op-1A2B3C4D5E6F7A8B", "1a2b3c4d5e6f7a8b"} {
		if _, err := DeriveRestoreTarget(source, op); err == nil {
			t.Fatal("malformed operation accepted", op)
		}
	}
	if _, err := DeriveRestoreTarget(config.ProvisioningConfiguration{}, "op-1a2b3c4d5e6f7a8b"); err == nil {
		t.Fatal("empty source accepted")
	}
}

func TestRestoreTargetKeepsTheDisposableNamespace(t *testing.T) {
	r, _ := requestFixture(t)
	var m map[string]any
	if json.Unmarshal(r.Configuration.Manifest().JSON(), &m) != nil {
		t.Fatal("fixture")
	}
	m["metadata"].(map[string]any)["class"] = "disposable"
	raw, _ := json.Marshal(m)
	raw = []byte(strings.ReplaceAll(string(raw), `"ctrldb-`, `"ctrldb-test-`))
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	source, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal("disposable fixture", err)
	}
	target, err := DeriveRestoreTarget(source, "op-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{target.Instance, target.DataDisk, target.Address, target.ServiceAccount} {
		if !strings.HasPrefix(name, config.TestResourcePrefix) {
			t.Fatal("disposable target left the test namespace", name)
		}
	}
}

func TestRestoreTargetPlanRequiresOnlyItsOwnResourcesAbsent(t *testing.T) {
	request, seed := requestFixture(t)
	target, err := DeriveRestoreTarget(request.Configuration, "op-1a2b3c4d5e6f7a8b")
	if err != nil {
		t.Fatal(err)
	}
	c := target.Configuration
	provider := func(path string) string { return "projects/" + c.Project() + "/" + path }
	shared := append(prerequisiteIdentityResources(request.Configuration),
		observation.Resource{Kind: observation.ResourceNetwork, Name: c.Network(), Project: c.Project(), Location: "global", ProviderID: provider("global/networks/" + c.Network())},
		observation.Resource{Kind: observation.ResourceSubnetwork, Name: c.Subnet(), Project: c.Project(), Location: c.Region(), ProviderID: provider("regions/" + c.Region() + "/subnetworks/" + c.Subnet())},
		observation.Resource{Kind: observation.ResourceSubnetwork, Name: request.Configuration.Subnet(), Project: c.Project(), Location: c.Region(), ProviderID: provider("regions/" + c.Region() + "/subnetworks/" + request.Configuration.Subnet())},
	)
	inventory := func(extra ...observation.Resource) Request {
		s := seed
		s.Resources = append(append([]observation.Resource(nil), shared...), extra...)
		v, err := observation.NewProvisioningInventory(s, c.Revision())
		if err != nil {
			t.Fatal(err)
		}
		r := request
		r.Configuration, r.Inventory = c, v
		return r
	}
	if _, err := Compile(inventory()); err == nil {
		t.Fatal("deployment compile accepted the existing shared network")
	}
	plan, err := CompileRestoreTarget(inventory())
	if err != nil {
		t.Fatal("restore target plan rejected beside the source deployment", err)
	}
	if !strings.Contains(string(plan.JSON()), target.Instance) {
		t.Fatal("plan does not render the target")
	}
	existing := observation.Resource{Kind: observation.ResourceInstance, Name: target.Instance, Project: c.Project(), Location: c.Zone(), ProviderID: provider("zones/" + c.Zone() + "/instances/" + target.Instance)}
	if _, err := CompileRestoreTarget(inventory(existing)); err == nil {
		t.Fatal("restore target plan adopted an existing target VM")
	}
}
