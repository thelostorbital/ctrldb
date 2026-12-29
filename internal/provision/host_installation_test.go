// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func installationPlanFixture(t *testing.T) Request {
	t.Helper()
	r, seed := requestFixture(t)
	var doc map[string]any
	if json.Unmarshal(r.Configuration.Manifest().JSON(), &doc) != nil {
		t.Fatal("fixture")
	}
	spec := doc["spec"].(map[string]any)
	h := spec["host"].(map[string]any)
	h["stackDir"] = "/opt/ctrldb-example"
	h["bootDisk"].(map[string]any)["imageFamily"] = "ubuntu-2204-lts"
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
	spec["pbm"].(map[string]any)["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	r.Configuration, err = config.ProvisioningConfigurationFromManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	r.Inventory, err = observation.NewProvisioningInventory(seed, r.Configuration.Revision())
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func TestDeploymentPlanBindsExactHostInstallationCandidate(t *testing.T) {
	r := installationPlanFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(p.JSON(), &wire) != nil {
		t.Fatal("plan")
	}
	expected, err := host.RenderProvisionedInstallation(r.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire.HostInstallation, expected.JSON()) || wire.HostInstallationSHA256 != expected.SHA256() || wire.MutationReady {
		t.Fatal("installation binding or readiness")
	}
	if _, err := Parse(p.JSON()); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"unit", "runtime", "image", "omitted", "digest"} {
		t.Run(fault, func(t *testing.T) {
			var changed planWire
			if json.Unmarshal(p.JSON(), &changed) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "unit":
				changed.HostInstallation = bytes.Replace(changed.HostInstallation, []byte("Restart=no"), []byte("Restart=always"), 1)
			case "runtime":
				changed.HostInstallation = bytes.Replace(changed.HostInstallation, []byte("/usr/bin/dockerd"), []byte("/usr/bin/foreign"), 1)
			case "image":
				changed.HostInstallation = bytes.Replace(changed.HostInstallation, []byte(host.MongoImageConfigDigest), []byte("sha256:"+strings.Repeat("f", 64)), 1)
			case "omitted":
				changed.HostInstallation = nil
			case "digest":
				changed.HostInstallationSHA256 = strings.Repeat("f", 64)
			}
			if fault != "digest" {
				if bytes.Equal(changed.HostInstallation, wire.HostInstallation) {
					t.Fatal("test did not change payload")
				}
				sum := sha256.Sum256(changed.HostInstallation)
				changed.HostInstallationSHA256 = hex.EncodeToString(sum[:])
			}
			if _, err := Parse(rehashReview(t, changed)); err == nil {
				t.Fatal("rehashed installation change accepted")
			}
		})
	}
}
func TestUnsupportedInstallationProfileRemainsBlocked(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(p.JSON(), &wire) != nil {
		t.Fatal("fixture")
	}
	found := false
	for _, blocker := range wire.Blockers {
		found = found || strings.Contains(blocker, "host installation settings")
	}
	if !found || len(wire.HostInstallation) != 0 || wire.HostInstallationSHA256 != "" || wire.MutationReady {
		t.Fatal("unsupported installation profile concealed")
	}
}
