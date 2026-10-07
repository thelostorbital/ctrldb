// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
)

func TestEscrowReviewBindsFourHostOnlySinksAndAddOnlyRole(t *testing.T) {
	manifest := stackManifest(t)
	escrow := manifest["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)
	escrow["secretPrefix"] = "ctrldb-staging-escrow-"
	c := stackConfiguration(t, manifest)
	actual, err := RenderProvisionedEscrow(c)
	if err != nil {
		t.Fatal(err)
	}
	var wire escrowWire
	if json.Unmarshal(actual.JSON(), &wire) != nil {
		t.Fatal("bad encoding")
	}
	if wire.ManifestSHA256 != c.Revision() || wire.WriterServiceAccount != c.HostServiceAccount() || wire.RoleID != "ctrldbEscrowWriter_staging" || wire.GrantScope != "each-secret" || len(wire.StandingReaders) != 0 || len(wire.Permissions) != 1 || wire.Permissions[0] != "secretmanager.versions.add" {
		t.Fatal("unsafe escrow authority projection")
	}
	expected := map[string]string{"root": "root-password", "pbm": "pbm-password", "keyfile": "mongod-keyfile", "cakey": "ca.key"}
	if len(wire.Secrets) != 4 || len(actual.SHA256()) != 64 {
		t.Fatal("missing sinks or binding")
	}
	for _, secret := range wire.Secrets {
		if secret.Name != "projects/example-project/secrets/ctrldb-staging-escrow-"+secret.Key || secret.HostFile != "recovery/"+expected[secret.Key] {
			t.Fatal("wrong escrow source or destination")
		}
		delete(expected, secret.Key)
	}
	if len(expected) != 0 || wire.Labels["purpose"] != "escrow" || wire.Labels["environment"] != c.Environment() || wire.Labels["managed-by"] != "ctrldb" {
		t.Fatal("missing sink or ownership labels")
	}
	copy := actual.JSON()
	copy[0] = '!'
	sinks := actual.Secrets()
	sinks[0].Name = "foreign"
	next, err := RenderProvisionedEscrow(c)
	if err != nil || !bytes.Equal(next.JSON(), actual.JSON()) || next.SHA256() != actual.SHA256() || actual.Secrets()[0].Name == "foreign" {
		t.Fatal("mutable or non-deterministic configuration")
	}
}

func TestEscrowTrustedProjectReadersAreExplicitAndHashBound(t *testing.T) {
	manifest := stackManifest(t)
	escrow := manifest["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)
	escrow["secretPrefix"] = "ctrldb-staging-escrow-"
	escrow["trustedProjectReaders"] = []any{
		map[string]any{"role": "roles/secretmanager.secretAccessor", "member": "serviceAccount:app@example-project.iam.gserviceaccount.com"},
		map[string]any{"role": "roles/owner", "member": "user:operator@example.invalid"},
	}
	c := stackConfiguration(t, manifest)
	actual, err := RenderProvisionedEscrow(c)
	if err != nil {
		t.Fatal(err)
	}
	var wire escrowWire
	if json.Unmarshal(actual.JSON(), &wire) != nil || wire.Schema != "HostEscrowConfigurationV2" || len(wire.StandingReaders) != 0 || len(wire.TrustedProjectReaders) != 2 {
		t.Fatal("explicit trusted-reader review missing")
	}
	if wire.TrustedProjectReaders[0].Role != "roles/owner" || wire.TrustedProjectReaders[1].Role != "roles/secretmanager.secretAccessor" {
		t.Fatal("trusted readers not canonicalized")
	}
	copy := actual.TrustedProjectReaders()
	copy[0].Member = "user:changed@example.invalid"
	if actual.TrustedProjectReaders()[0] != wire.TrustedProjectReaders[0] {
		t.Fatal("trusted-reader list shared mutable storage")
	}
	escrow["trustedProjectReaders"].([]any)[1].(map[string]any)["member"] = "user:other@example.invalid"
	changed, err := RenderProvisionedEscrow(stackConfiguration(t, manifest))
	if err != nil || changed.SHA256() == actual.SHA256() {
		t.Fatal("changed trusted reader retained approval digest")
	}
	escrow["trustedProjectReaders"].([]any)[1].(map[string]any)["member"] = "group:operators@example.invalid"
	if got, err := RenderProvisionedEscrow(stackConfiguration(t, manifest)); err == nil || len(got.JSON()) != 0 {
		t.Fatal("group reader accepted as an exact trusted principal")
	}
}

func TestEscrowUnsupportedConfigurationIsNotSilentlyRewritten(t *testing.T) {
	for _, fault := range []string{"disabled", "old prefix", "foreign prefix", "traversal", "missing suffix"} {
		t.Run(fault, func(t *testing.T) {
			manifest := stackManifest(t)
			e := manifest["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)
			e["secretPrefix"] = "ctrldb-staging-escrow-"
			switch fault {
			case "disabled":
				e["enabled"] = false
			case "old prefix":
				e["secretPrefix"] = "ctrldb-staging"
			case "foreign prefix":
				e["secretPrefix"] = "ctrldb-other-escrow-"
			case "traversal":
				e["secretPrefix"] = "../ctrldb-staging-escrow-"
			case "missing suffix":
				e["secretPrefix"] = "ctrldb-staging-escrow"
			}
			actual, err := RenderProvisionedEscrow(stackConfiguration(t, manifest))
			if err == nil || len(actual.JSON()) != 0 || strings.Contains(err.Error(), "../") {
				t.Fatal("unsupported escrow profile accepted or input echoed")
			}
		})
	}
	if _, err := RenderProvisionedEscrow(config.ProvisioningConfiguration{}); err == nil {
		t.Fatal("empty configuration accepted")
	}
}

func TestEscrowRefusesDisposableEvenWithSupportedSinks(t *testing.T) {
	manifest := stackManifest(t)
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.ReplaceAll(data, []byte("ctrldb-"), []byte("ctrldb-test-"))
	if json.Unmarshal(data, &manifest) != nil {
		t.Fatal("fixture")
	}
	metadata := manifest["metadata"].(map[string]any)
	metadata["name"], metadata["class"] = "test-staging", "disposable"
	e := manifest["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)
	e["secretPrefix"] = "ctrldb-test-staging-escrow-"
	// An operator-applied disposable deployment is a full rehearsal.
	if got, err := RenderProvisionedEscrow(stackConfiguration(t, manifest)); err != nil || len(got.Secrets()) != 4 {
		t.Fatal("disposable deployment lost escrow", err)
	}
	// A test-isolation harness never escrows.
	raw, err := os.ReadFile("../cli/testdata/manifest-disposable.json")
	var harness map[string]any
	if err != nil || json.Unmarshal(raw, &harness) != nil {
		t.Fatal("harness fixture")
	}
	manifest["spec"].(map[string]any)["testIsolation"] = harness["spec"].(map[string]any)["testIsolation"]
	c := stackConfiguration(t, manifest)
	if got, err := RenderProvisionedEscrow(c); err == nil || len(got.JSON()) != 0 {
		t.Fatal("disposable harness gained escrow capability")
	}
}
