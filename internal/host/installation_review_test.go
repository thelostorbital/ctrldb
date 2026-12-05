// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

func TestInstallationReviewContainsExactExecutorInputs(t *testing.T) {
	manifest := stackManifest(t)
	manifest["spec"].(map[string]any)["host"].(map[string]any)["bootDisk"].(map[string]any)["imageFamily"] = "ubuntu-2204-lts"
	c := stackConfiguration(t, manifest)
	review, err := RenderProvisionedInstallation(c)
	if err != nil {
		t.Fatal(err)
	}
	var wire installationReviewWire
	if json.Unmarshal(review.JSON(), &wire) != nil || wire.ManifestSHA256 != c.Revision() || len(wire.Files) != 7 {
		t.Fatal("installation inputs missing")
	}
	layout, err := hostlayout.New(wire.StackDirectory, wire.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	stack, err := RenderProvisionedStack(c)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string][]byte{"runtime-catalog": hostruntime.CatalogJSON(), "container-layout": stack.ComposeJSON(), "mongod-configuration": stack.MongodJSON(), "engine-configuration": engine.DaemonJSON(), "engine-service": engine.ServiceUnit(), "containerd-configuration": engine.ContainerdTOML(), "containerd-service": engine.ContainerdUnit()}
	for _, file := range wire.Files {
		sum := sha256.Sum256(expected[file.Role])
		if !bytes.Equal([]byte(file.Content), expected[file.Role]) || file.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatal("review differs from executor inputs", file.Role)
		}
		delete(expected, file.Role)
	}
	if len(expected) != 0 || wire.EngineSHA256 != engine.SHA256() || wire.RuntimeCatalogSHA256 != hostruntime.CatalogSHA256() || wire.MongoImage != MongoImage || wire.MongoImageConfigDigest != MongoImageConfigDigest || wire.PBMImage != PBMImage || wire.PBMImageConfigDigest != PBMImageConfigDigest {
		t.Fatal("incomplete candidate pins")
	}
	sum := sha256.Sum256(review.JSON())
	if review.SHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("review digest")
	}
	copy := review.JSON()
	copy[0] = '!'
	if review.JSON()[0] != '{' {
		t.Fatal("mutable review")
	}
}
func TestInstallationReviewRejectsDifferentOSAndImagePins(t *testing.T) {
	for _, fault := range []string{"family", "publisher", "mongo"} {
		t.Run(fault, func(t *testing.T) {
			wire := stackManifest(t)
			spec := wire["spec"].(map[string]any)
			boot := spec["host"].(map[string]any)["bootDisk"].(map[string]any)
			boot["imageFamily"] = "ubuntu-2204-lts"
			switch fault {
			case "family":
				boot["imageFamily"] = "ubuntu-2404-lts-amd64"
			case "publisher":
				boot["imageProject"] = "other-images"
			case "mongo":
				spec["mongodb"].(map[string]any)["majorLine"] = "7.0"
			}
			if review, err := RenderProvisionedInstallation(stackConfiguration(t, wire)); err == nil || review.SHA256() != "" {
				t.Fatal("unsupported installation admitted")
			}
		})
	}
}
