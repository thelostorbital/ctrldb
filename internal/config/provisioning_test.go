// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
	"testing"
)

func provisioningManifestFixture(t *testing.T) map[string]any {
	t.Helper()
	manifest := manifestFixtureMap(t)
	nestedMap(t, manifest, "spec", "gcp")["networkProvisioning"] = map[string]any{"cidr": "10.20.0.0/24", "router": "ctrldb-staging-router", "nat": "ctrldb-staging-nat"}
	nestedMap(t, manifest, "spec", "topology")["target"] = "single-member"
	return manifest
}

func TestProvisioningConfigurationPreservesExplicitTargetAndManifest(t *testing.T) {
	manifest := provisioningManifestFixture(t)
	document, err := DecodeManifest(marshalManifest(t, manifest))
	if err != nil {
		t.Fatal(err)
	}
	c, err := ProvisioningConfigurationFromManifest(document)
	if err != nil {
		t.Fatal(err)
	}
	if at, jitter := c.BackupSchedule(); at != "01:00" || jitter != 10 {
		t.Fatal("backup schedule lost", at, jitter)
	}
	if c.Project() != "example-project" || c.NetworkCIDR() != "10.20.0.0/24" || c.Instance() != "ctrldb-staging-1" || c.Router() != "ctrldb-staging-router" || c.PrivateAddress() != "10.20.0.10" || len(c.Revision()) != 64 {
		t.Fatal("explicit target lost")
	}
	returned := c.Manifest().JSON()
	returned[0] = '!'
	if string(c.Manifest().JSON()) != string(document.JSON()) {
		t.Fatal("projection aliases caller bytes or loses manifest settings")
	}
	nestedMap(t, manifest, "spec", "gcp", "networkProvisioning")["nat"] = "ctrldb-other-nat"
	changed, err := DecodeManifest(marshalManifest(t, manifest))
	if err != nil {
		t.Fatal(err)
	}
	other, err := ProvisioningConfigurationFromManifest(changed)
	if err != nil || other.Revision() == c.Revision() {
		t.Fatal("target change retained manifest identity", err)
	}
}

func TestProvisioningConfigurationRejectsUnsupportedShapes(t *testing.T) {
	for _, fault := range []string{"missing creation inputs", "shared VPC", "multiple hosts", "HA target", "different zone", "nonvoter", "regional disk", "ext4", "foreign identity", "local backup timezone", "backup jitter"} {
		t.Run(fault, func(t *testing.T) {
			manifest := provisioningManifestFixture(t)
			switch fault {
			case "missing creation inputs":
				delete(nestedMap(t, manifest, "spec", "gcp"), "networkProvisioning")
			case "shared VPC":
				nestedMap(t, manifest, "spec", "gcp", "sharedVpc")["hostProject"] = "other-project"
			case "multiple hosts":
				host := nestedMap(t, manifest, "spec", "host")
				host["members"] = append(host["members"].([]any), map[string]any{"name": "ctrldb-staging-2", "ordinal": 2, "zone": "us-central1-b", "memberName": "mongodb-2"})
			case "HA target":
				nestedMap(t, manifest, "spec", "topology")["target"] = "three-member"
			case "different zone":
				nestedMap(t, manifest, "spec", "host")["members"].([]any)[0].(map[string]any)["zone"] = "us-central1-b"
			case "nonvoter":
				nestedMap(t, manifest, "spec", "topology")["members"].([]any)[0].(map[string]any)["votes"] = 0
			case "regional disk":
				nestedMap(t, manifest, "spec", "host", "dataDisk")["scope"] = "regional"
			case "ext4":
				nestedMap(t, manifest, "spec", "host", "dataDisk")["filesystem"] = "ext4"
			case "foreign identity":
				nestedMap(t, manifest, "spec", "host")["serviceAccount"] = "host@other-project.iam.gserviceaccount.com"
			case "local backup timezone":
				nestedMap(t, manifest, "spec", "pbm", "backup", "schedule")["timezone"] = "Asia/Kolkata"
			case "backup jitter":
				nestedMap(t, manifest, "spec", "pbm", "backup", "schedule")["jitterMinutes"] = 61
			}
			document, err := DecodeManifestEnvelope(marshalManifest(t, manifest))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ProvisioningConfigurationFromManifest(document); err == nil {
				t.Fatal("unsupported shape accepted")
			}
		})
	}
}

func TestProvisioningNetworkRejectsUnsafeRangesAndAddresses(t *testing.T) {
	tests := []struct{ cidr, ip string }{
		{"10.20.0.1/24", "10.20.0.10"}, {"203.0.113.0/24", "203.0.113.10"},
		{"10.20.0.0/30", "10.20.0.2"}, {"10.20.0.0/24", "10.20.1.10"},
		{"10.20.0.0/24", "10.20.0.0"}, {"10.20.0.0/24", "10.20.0.1"},
		{"10.20.0.0/24", "10.20.0.254"}, {"10.20.0.0/24", "10.20.0.255"},
		{"10.0.0.0/8", "10.20.0.10"},
	}
	for _, test := range tests {
		t.Run(test.cidr+"-"+test.ip, func(t *testing.T) {
			manifest := provisioningManifestFixture(t)
			nestedMap(t, manifest, "spec", "gcp", "networkProvisioning")["cidr"] = test.cidr
			nestedMap(t, manifest, "spec", "host", "privateAddress")["ip"] = test.ip
			_, err := DecodeManifest(marshalManifest(t, manifest))
			if !errors.Is(err, ErrInvalidProvisioningConfiguration) {
				t.Fatal("unsafe network passed normal manifest validation", err)
			}
			if strings.Contains(err.Error(), test.ip) || strings.Contains(err.Error(), test.cidr) {
				t.Fatal("error rendered input values")
			}
		})
	}
	for _, ip := range []string{"10.20.0.2", "10.20.0.5"} {
		manifest := provisioningManifestFixture(t)
		nestedMap(t, manifest, "spec", "gcp", "networkProvisioning")["cidr"] = "10.20.0.0/29"
		nestedMap(t, manifest, "spec", "host", "privateAddress")["ip"] = ip
		if _, err := DecodeManifest(marshalManifest(t, manifest)); err != nil {
			t.Fatal("usable boundary rejected", err)
		}
	}
}

func TestProvisioningProjectionCannotBypassSchema(t *testing.T) {
	for _, fault := range []string{"unknown", "missing router", "null"} {
		t.Run(fault, func(t *testing.T) {
			manifest := provisioningManifestFixture(t)
			network := nestedMap(t, manifest, "spec", "gcp", "networkProvisioning")
			switch fault {
			case "unknown":
				network["allowPublic"] = true
			case "missing router":
				delete(network, "router")
			case "null":
				nestedMap(t, manifest, "spec", "gcp")["networkProvisioning"] = nil
			}
			document, err := DecodeManifestEnvelope(marshalManifest(t, manifest))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ProvisioningConfigurationFromManifest(document); !errors.Is(err, ErrManifestSchemaViolation) {
				t.Fatal("schema bypass accepted", err)
			}
		})
	}
}

func TestProvisioningConfigurationAcceptsExplicitNonDefaultRegion(t *testing.T) {
	encoded := strings.ReplaceAll(string(marshalManifest(t, provisioningManifestFixture(t))), "us-central1", "europe-west1")
	document, err := DecodeManifest([]byte(encoded))
	if err != nil {
		t.Fatal(err)
	}
	target, err := ProvisioningConfigurationFromManifest(document)
	if err != nil || target.Region() != "europe-west1" || target.Zone() != "europe-west1-a" {
		t.Fatal("hard-coded location", err)
	}
}

func TestProvisioningConfigurationRejectsNonDisposableNamesInDisposableEnvironment(t *testing.T) {
	manifest := provisioningManifestFixture(t)
	manifest["metadata"].(map[string]any)["class"] = "disposable"
	document, err := DecodeManifest(marshalManifest(t, manifest))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProvisioningConfigurationFromManifest(document); !errors.Is(err, ErrInvalidProvisioningConfiguration) {
		t.Fatal("new test targets escaped reserved namespace", err)
	}
}

func TestProvisioningNetworkRejectsRestoreIdentityAndTestRangeOverlap(t *testing.T) {
	for _, fault := range []string{"restore identity", "test range"} {
		t.Run(fault, func(t *testing.T) {
			manifest := provisioningManifestFixture(t)
			if fault == "restore identity" {
				nestedMap(t, manifest, "spec", "pbm", "verification", "network")["subnet"] = nestedMap(t, manifest, "spec", "gcp")["subnet"]
			} else {
				manifest = validHarnessManifest(t)
				nestedMap(t, manifest, "spec", "gcp")["networkProvisioning"] = map[string]any{"cidr": "10.40.0.0/24", "router": "ctrldb-test-router-new", "nat": "ctrldb-test-nat-new"}
				nestedMap(t, manifest, "spec", "host", "privateAddress")["ip"] = "10.40.0.10"
			}
			if _, err := DecodeManifest(marshalManifest(t, manifest)); !errors.Is(err, ErrInvalidProvisioningConfiguration) {
				t.Fatal("network isolation conflict accepted", err)
			}
		})
	}
}
