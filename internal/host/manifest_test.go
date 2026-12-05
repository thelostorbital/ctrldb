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

func stackManifest(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	document, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	spec := wire["spec"].(map[string]any)
	spec["gcp"].(map[string]any)["networkProvisioning"] = map[string]any{"cidr": "10.20.0.0/24", "router": "ctrldb-staging-router", "nat": "ctrldb-staging-nat"}
	spec["topology"].(map[string]any)["target"] = "single-member"
	spec["host"].(map[string]any)["stackDir"] = "/opt/ctrldb-example"
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(MongoImage, "@", 2)[1]
	spec["pbm"].(map[string]any)["imageDigest"] = strings.SplitN(PBMImage, "@", 2)[1]
	return wire
}
func stackConfiguration(t *testing.T, wire map[string]any) config.ProvisioningConfiguration {
	t.Helper()
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	document, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestRenderProvisionedStackUsesManifest(t *testing.T) {
	wire := stackManifest(t)
	spec := wire["spec"].(map[string]any)
	spec["mongodb"].(map[string]any)["replicaSet"] = "exampleRS"
	files, err := RenderProvisionedStack(stackConfiguration(t, wire))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(files.ComposeJSON(), []byte("/var/lib/mongodb/mongod")) || !bytes.Contains(files.ComposeJSON(), []byte("/opt/ctrldb-example/")) || !bytes.Contains(files.MongodJSON(), []byte("exampleRS")) {
		t.Fatal("manifest host values ignored")
	}
	if _, err := RenderProvisionedStack(config.ProvisioningConfiguration{}); err == nil {
		t.Fatal("zero configuration accepted")
	}
}
func TestRenderProvisionedStackRefusesUnsupportedConfiguration(t *testing.T) {
	for _, fault := range []string{"mongo pin", "pbm pin", "version", "major line", "public CA", "client certificates", "long certificate", "stack path", "data path"} {
		t.Run(fault, func(t *testing.T) {
			wire := stackManifest(t)
			spec := wire["spec"].(map[string]any)
			mongo := spec["mongodb"].(map[string]any)
			pbm := spec["pbm"].(map[string]any)
			host := spec["host"].(map[string]any)
			tls := mongo["tls"].(map[string]any)
			switch fault {
			case "mongo pin":
				mongo["imageDigest"] = "sha256:" + strings.Repeat("0", 64)
			case "pbm pin":
				pbm["imageDigest"] = "sha256:" + strings.Repeat("0", 64)
			case "version":
				pbm["version"] = "2.14.0"
			case "major line":
				mongo["majorLine"] = "7.0"
			case "public CA":
				tls["caKind"] = "public"
			case "client certificates":
				tls["clientCerts"] = "required"
			case "long certificate":
				tls["serverCertDays"] = 365
			case "stack path":
				host["stackDir"] = "/opt/ctrldb/../elsewhere"
			case "data path":
				host["dataDisk"].(map[string]any)["mount"] = "/etc/database"
			}
			files, err := RenderProvisionedStack(stackConfiguration(t, wire))
			if err == nil || len(files.ComposeJSON()) != 0 {
				t.Fatal("unsupported request silently rewritten")
			}
		})
	}
}
