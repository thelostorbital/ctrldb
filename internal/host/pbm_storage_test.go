// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package host

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

func TestPBMStoragePreservesManifestAndUsesKeylessCredentials(t *testing.T) {
	wire := pbmStorageManifest(t)
	p := wire["spec"].(map[string]any)["pbm"].(map[string]any)
	p["bucket"] = "example-backup-storage"
	p["prefix"] = "pbm/Example_1"
	p["backup"].(map[string]any)["compression"] = "s2"
	p["backup"].(map[string]any)["parallelCollections"] = 1
	p["pitr"].(map[string]any)["enabled"] = false
	p["pitr"].(map[string]any)["oplogSpanMin"] = 7
	configuration := stackConfiguration(t, wire)
	rendered, err := RenderProvisionedPBMStorage(configuration)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if json.Unmarshal(rendered.JSON(), &out) != nil {
		t.Fatal("invalid JSON")
	}
	storage := out["storage"].(map[string]any)
	gcs := storage["gcs"].(map[string]any)
	credentials := gcs["credentials"].(map[string]any)
	if storage["type"] != "gcs" || gcs["bucket"] != "example-backup-storage" || gcs["prefix"] != "pbm/Example_1" || len(credentials) != 1 || credentials["workloadIdentity"] != true {
		t.Fatal("destination or keyless identity changed")
	}
	pitr := out["pitr"].(map[string]any)
	if pitr["enabled"] != false || pitr["oplogSpanMin"] != float64(7) || rendered.PITRSpan() != 7*time.Minute {
		t.Fatal("manifest PITR choice changed")
	}
	backup := out["backup"].(map[string]any)
	if backup["compression"] != "s2" || backup["numParallelCollections"] != float64(1) {
		t.Fatal("unsupported backup settings")
	}
	if rendered.ManifestRevision() != configuration.Revision() || len(rendered.SHA256()) != 64 {
		t.Fatal("manifest binding absent")
	}
	copy := rendered.JSON()
	copy[0] = '!'
	again, err := RenderProvisionedPBMStorage(configuration)
	if err != nil || !bytes.Equal(again.JSON(), rendered.JSON()) || again.SHA256() != rendered.SHA256() {
		t.Fatal("configuration mutable or nondeterministic")
	}
	p["prefix"] = "pbm/other"
	changed, err := RenderProvisionedPBMStorage(stackConfiguration(t, wire))
	if err != nil || changed.SHA256() == rendered.SHA256() || changed.ManifestRevision() == rendered.ManifestRevision() {
		t.Fatal("destination change retained approval binding")
	}
	if _, err := RenderProvisionedPBMStorage(config.ProvisioningConfiguration{}); err == nil {
		t.Fatal("zero manifest accepted")
	}
}
func TestPBMStorageRejectsAmbiguousPrefixAndUnsupportedProfile(t *testing.T) {
	for _, prefix := range []string{"/absolute", "../other", "pbm/../other", "pbm//other", "pbm/./other", "pbm/", ".", "pbm/%2e%2e/other", "pbm\\other", "pbm/é", strings.Repeat("a", 513)} {
		wire := pbmStorageManifest(t)
		p := wire["spec"].(map[string]any)["pbm"].(map[string]any)
		p["prefix"] = prefix
		got, err := RenderProvisionedPBMStorage(stackConfiguration(t, wire))
		if err == nil || len(got.JSON()) != 0 {
			t.Fatal("ambiguous prefix accepted", prefix)
		}
	}
	for _, fault := range []string{"compression", "parallel", "interval"} {
		wire := pbmStorageManifest(t)
		p := wire["spec"].(map[string]any)["pbm"].(map[string]any)
		switch fault {
		case "compression":
			p["backup"].(map[string]any)["compression"] = "gzip"
		case "parallel":
			p["backup"].(map[string]any)["parallelCollections"] = 2
		case "interval":
			p["pitr"].(map[string]any)["oplogSpanMin"] = int64(1 << 62)
		}
		got, err := RenderProvisionedPBMStorage(stackConfiguration(t, wire))
		if err == nil || len(got.JSON()) != 0 {
			t.Fatal("unsupported profile accepted", fault)
		}
	}
}

// The general manifest fixture requests four collection workers; the initial
// tested host profile uses one. Start every rejection case from a supported
// input so an unrelated unsupported setting cannot make it pass accidentally.
func pbmStorageManifest(t *testing.T) map[string]any {
	t.Helper()
	wire := stackManifest(t)
	pbm := wire["spec"].(map[string]any)["pbm"].(map[string]any)
	pbm["backup"].(map[string]any)["parallelCollections"] = 1
	if _, err := RenderProvisionedPBMStorage(stackConfiguration(t, wire)); err != nil {
		t.Fatal("invalid supported storage fixture", err)
	}
	return wire
}

func TestPBMStoragePITRIntervalBoundaries(t *testing.T) {
	for _, span := range []int64{1, (1<<63 - 1) / 60000000000} {
		wire := pbmStorageManifest(t)
		pbm := wire["spec"].(map[string]any)["pbm"].(map[string]any)
		pbm["pitr"].(map[string]any)["enabled"] = true
		pbm["pitr"].(map[string]any)["oplogSpanMin"] = span
		got, err := RenderProvisionedPBMStorage(stackConfiguration(t, wire))
		if err != nil {
			t.Fatal("representable interval rejected", err)
		}
		var out struct {
			PITR struct {
				Enabled      bool
				OplogSpanMin int64
			}
		}
		if json.Unmarshal(got.JSON(), &out) != nil || !out.PITR.Enabled || out.PITR.OplogSpanMin != span {
			t.Fatal("PITR request changed")
		}
	}
	wire := pbmStorageManifest(t)
	pbm := wire["spec"].(map[string]any)["pbm"].(map[string]any)
	pbm["pitr"].(map[string]any)["oplogSpanMin"] = int64((1<<63-1)/60000000000 + 1)
	if _, err := RenderProvisionedPBMStorage(stackConfiguration(t, wire)); err == nil {
		t.Fatal("first overflowing interval accepted")
	}
}
