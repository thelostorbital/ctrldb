// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func backupStoragePlanFixture(t *testing.T, edit func(pbm map[string]any)) (Plan, Request) {
	t.Helper()
	request, seed := requestFixture(t)
	request.BootImage = diskImageFixture(t, request)
	var manifest map[string]any
	if err := json.Unmarshal(request.Configuration.Manifest().JSON(), &manifest); err != nil {
		t.Fatal(err)
	}
	spec := manifest["spec"].(map[string]any)
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
	pbm := spec["pbm"].(map[string]any)
	pbm["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
	pbm["backup"].(map[string]any)["parallelCollections"] = 1
	pbm["replication"].(map[string]any)["drVersioning"].(map[string]any)["noncurrentRetentionDays"] = 60
	if edit != nil {
		edit(pbm)
	}
	encoded, _ := json.Marshal(manifest)
	doc, err := config.DecodeManifest(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if request.Configuration, err = config.ProvisioningConfigurationFromManifest(doc); err != nil {
		t.Fatal(err)
	}
	if request.Inventory, err = observation.NewProvisioningInventory(seed, request.Configuration.Revision()); err != nil {
		t.Fatal(err)
	}
	request.BootImage = diskImageFixture(t, request)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	return plan, request
}

func TestBackupStorageReviewBindsProtectedBucketsAndExactIAM(t *testing.T) {
	plan, request := backupStoragePlanFixture(t, nil)
	requests, err := plan.BackupStorageRequests(request.Now)
	if err != nil || len(requests) != len(BackupStorageKinds) {
		t.Fatal("missing backup storage review", err)
	}
	for i, r := range requests {
		if r.ResourceID != BackupStorageKinds[i] || r.Project != request.Configuration.Project() {
			t.Fatal("backup storage order or project", r.ResourceID)
		}
	}
	var home, dr BackupBucketBody
	var homeIAM, drIAM BackupBucketIAMBody
	var deny BackupDenyBody
	for i, target := range []any{&home, &dr, &homeIAM, &drIAM} {
		if json.Unmarshal(requests[3+i].Body, target) != nil {
			t.Fatal("backup body")
		}
	}
	if json.Unmarshal(requests[9].Body, &deny) != nil || deny.Class != "permanent-home" || deny.Bucket != home.Name {
		t.Fatal("deny body")
	}
	if home.Location != request.Configuration.Region() || dr.Location == home.Location || home.Versioning.Enabled || !dr.Versioning.Enabled || home.Lifecycle != nil || dr.Lifecycle == nil || dr.Lifecycle.Rule[0].Condition.DaysSinceNoncurrentTime != 60 || dr.Lifecycle.Rule[0].Condition.IsLive || home.SoftDeletePolicy.RetentionDurationSeconds != "2592000" || home.IAMConfiguration.PublicAccessPrevention != "enforced" || !home.IAMConfiguration.UniformBucketLevelAccess.Enabled {
		t.Fatal("protected bucket settings", home, dr)
	}
	hostMember := "serviceAccount:" + request.Configuration.HostServiceAccount()
	writers := func(b BackupBucketIAMBody) []string {
		for _, binding := range b.Bindings {
			if binding.Role == "roles/storage.objectUser" {
				return binding.Members
			}
		}
		return nil
	}
	if !slices.Equal(writers(homeIAM), []string{hostMember}) || slices.Contains(writers(drIAM), hostMember) {
		t.Fatal("host identity must write only home storage")
	}
	for _, binding := range drIAM.Bindings {
		if slices.Contains(binding.Members, hostMember) {
			t.Fatal("host identity granted DR access")
		}
	}
	for _, fault := range []string{"host-dr-writer", "public-reader", "no-deny"} {
		t.Run(fault, func(t *testing.T) {
			var wire planWire
			if json.Unmarshal(plan.JSON(), &wire) != nil {
				t.Fatal("plan")
			}
			switch fault {
			case "host-dr-writer":
				changed := drIAM
				changed.Bindings = append(slices.Clone(changed.Bindings), BackupIAMBinding{Role: "roles/storage.objectAdmin", Members: []string{hostMember}})
				wire.BackupStorageRequests[6].Body, _ = json.Marshal(changed)
			case "public-reader":
				changed := homeIAM
				changed.Bindings = append(slices.Clone(changed.Bindings), BackupIAMBinding{Role: "roles/storage.objectViewer", Members: []string{"allUsers"}})
				wire.BackupStorageRequests[5].Body, _ = json.Marshal(changed)
			case "no-deny":
				wire.BackupStorageRequests = wire.BackupStorageRequests[:9]
			}
			wire.DocumentSHA256 = ""
			raw, _ := json.Marshal(wire)
			sum := sha256.Sum256(raw)
			wire.DocumentSHA256 = hex.EncodeToString(sum[:])
			raw, _ = json.Marshal(wire)
			if _, err := Parse(raw); err == nil {
				t.Fatal("expanded backup storage review accepted")
			}
		})
	}
}

func TestBackupStorageReviewBlocksUnsupportedProtection(t *testing.T) {
	plan, request := backupStoragePlanFixture(t, func(pbm map[string]any) {
		pbm["replication"].(map[string]any)["drVersioning"].(map[string]any)["noncurrentRetentionDays"] = 30
	})
	if _, err := plan.BackupStorageRequests(request.Now); err == nil {
		t.Fatal("unsupported protection produced creation requests")
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil || wire.MutationReady || !slices.ContainsFunc(wire.Blockers, func(b string) bool { return strings.HasPrefix(b, "protected backup storage requires") }) {
		t.Fatal("unsupported protection not visibly blocked")
	}
}
