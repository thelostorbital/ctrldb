// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// Explicit opt-in only: reads identity/API state and evaluates one actual
// project permission. It creates no resources and never changes SDK config.
func TestLivePermissionContext(t *testing.T) {
	manifest := os.Getenv("CTRLDB_LIVE_PERMISSION_CONTEXT_MANIFEST")
	if manifest == "" {
		t.Skip("live permission-context verification not requested")
	}
	account, executable := os.Getenv("CTRLDB_LIVE_ACCOUNT"), os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	if account == "" || executable == "" {
		t.Fatal("explicit account and SDK required")
	}
	content, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal("manifest unavailable")
	}
	document, err := config.DecodeManifestEnvelope(content)
	if err != nil {
		t.Fatal("manifest rejected")
	}
	configuration, err := config.HarnessConfigurationFromManifest(document)
	if err != nil {
		t.Fatal("harness configuration rejected")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal("home unavailable")
	}
	sdk := os.Getenv("CLOUDSDK_CONFIG")
	if sdk == "" {
		sdk = filepath.Join(home, ".config", "gcloud")
	}
	search := filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH")
	clock := func() time.Time { return time.Now().UTC() }
	read, err := NewReadClient(ReadClientOptions{GcloudPath: executable, SearchPath: search, Home: home, CloudSDKConfig: sdk, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: observation.MaxEvidenceLifetime, Clock: clock})
	if err != nil {
		t.Fatal("read client rejected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), observation.MaxEvidenceLifetime)
	defer cancel()
	proof, err := read.observePermissionContext(ctx, account, configuration)
	if err != nil {
		t.Fatal(err)
	}
	iam, err := NewIAMClient(IAMClientOptions{GcloudPath: executable, SearchPath: search, Home: home, CloudSDKConfig: sdk, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, ScratchDirectory: privateTempDir(t), Clock: clock})
	if err != nil {
		t.Fatal("IAM client rejected")
	}
	grants, _, err := bootstrap.InitialPermissionCatalogue(configuration, account)
	if err != nil {
		t.Fatal(err)
	}
	var selected []bootstrap.PermissionGrant
	for _, grant := range grants {
		if grant.Permission == "storage.buckets.list" {
			selected = []bootstrap.PermissionGrant{grant}
			break
		}
	}
	if len(selected) != 1 {
		t.Fatal("project bucket observation requirement missing")
	}
	evidence, err := iam.proveBootstrapGrantsWithContext(ctx, account, configuration, proof, selected)
	if err != nil || len(evidence.Grants) != 1 {
		t.Fatal("live permission decision failed", err)
	}
	t.Log("verified fresh SDK/account/project/API context and one project bucket-list permission; no inventory or mutations")
	if bucket, object := os.Getenv("CTRLDB_LIVE_RECORD_BUCKET"), os.Getenv("CTRLDB_LIVE_RECORD_OBJECT"); bucket != "" && object != "" {
		if !storageBucketNamePattern.MatchString(bucket) || !storageObjectNamePattern.MatchString(object) {
			t.Fatal("invalid explicit object probe")
		}
		grants := make([]bootstrap.PermissionGrant, 0, 3)
		for _, permission := range []string{"storage.objects.get", "storage.objects.create", "storage.objects.delete"} {
			grants = append(grants, bootstrap.PermissionGrant{PermissionRequirement: bootstrap.PermissionRequirement{
				StepID: "record-metadata-probe", Identity: domain.IdentityHuman, Principal: account, Permission: permission, ResourceID: "metadata-probe",
				FullResourceName: "//storage.googleapis.com/projects/_/buckets/" + bucket, ResourceName: "projects/_/buckets/" + bucket + "/objects/" + object,
				ResourceService: "storage.googleapis.com", ResourceType: "storage.googleapis.com/Object"}, Granted: true})
		}
		proof, err := iam.proveBootstrapGrantsWithContext(ctx, account, configuration, proof, grants)
		if err != nil || len(proof.Grants) != 3 {
			t.Fatal("exact object permission shape rejected", err)
		}
		t.Log("verified get/create/delete decisions with exact object condition context; no object mutations; conditional-deny behavior not tested")
	}

}
