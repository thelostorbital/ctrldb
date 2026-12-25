// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

func TestEnrollmentRejectsUnsupportedInstallationBeforeWriting(t *testing.T) {
	for _, field := range []string{"imageFamily", "imageProject"} {
		t.Run(field, func(t *testing.T) {
			root, data, release, pin, client := enrollmentFixture(t)
			var enrollment SessionEnrollmentInput
			var input RunnerInput
			if json.Unmarshal(data, &enrollment) != nil || json.Unmarshal(enrollment.RunnerInput, &input) != nil {
				t.Fatal("fixture")
			}
			var manifest map[string]any
			if json.Unmarshal(input.Manifest, &manifest) != nil {
				t.Fatal("manifest fixture")
			}
			boot := manifest["spec"].(map[string]any)["host"].(map[string]any)["bootDisk"].(map[string]any)
			if field == "imageFamily" {
				boot[field] = "ubuntu-2404-lts-amd64"
			} else {
				boot[field] = "foreign-image-project"
			}
			raw, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := config.DecodeManifest(raw)
			if err != nil {
				t.Fatal(err)
			}
			configuration, err := config.ProvisioningConfigurationFromManifest(doc)
			if err != nil {
				t.Fatal("test must reach the installation profile boundary", err)
			}
			// Rebind the manifest hash so this tests profile enforcement, not
			// the earlier generic manifest-integrity check.
			input.Manifest = doc.JSON()
			input.Request.ManifestSHA256 = configuration.Revision()
			enrollment.RunnerInput, err = json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseRunnerInput(enrollment.RunnerInput, time.Now().UTC()); err == nil {
				t.Error("runner accepted an unsupported runtime OS profile")
			}
			data, err = json.Marshal(enrollment)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := enrollSession(context.Background(), root, data, release, "0.1.1-dev", pin, client); err == nil {
				t.Error("unsupported installation enrolled")
			}
			for _, name := range []string{"controller-enrollment.intent.json", "controller-enrollment.result.json", "controller-session.pub", "operation-input.json", claimName} {
				if _, err := root.Lstat(name); !os.IsNotExist(err) {
					t.Errorf("unsupported installation wrote %s", name)
				}
			}
		})
	}
}
