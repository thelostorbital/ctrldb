// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Read-only comparison against private original provider evidence. This does
// not import ownership, authorize mutations or prove denial for all principals.
func TestLiveGoogleDeploymentDeletionGuard(t *testing.T) {
	path := os.Getenv("CTRLDB_LIVE_DELETION_GUARD")
	if path == "" {
		t.Skip("live deletion guard readback not requested")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 128<<10 {
		t.Fatal("private guard evidence unavailable")
	}
	var r deploymentDeletionGuardRequest
	if decodeProviderJSON(raw, &r, false) != nil {
		t.Fatal("private guard evidence invalid")
	}
	credentials := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if credentials == "" {
		t.Fatal("explicit Go credentials required")
	}
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	home, err := os.UserHomeDir()
	if err != nil || executable == "" {
		t.Fatal("explicit SDK and home required")
	}
	config := os.Getenv("CLOUDSDK_CONFIG")
	if config == "" {
		config = filepath.Join(home, ".config", "gcloud")
	}
	c, err := NewReadClient(ReadClientOptions{GoogleCredentialsFile: credentials, GcloudPath: executable, SearchPath: filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: config, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal("Go reader rejected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	observation, err := c.observeDeploymentDeletionGuard(ctx, r)
	if err != nil || len(observation.original) == 0 {
		t.Fatal("original guard identity and content not proven", err)
	}
	runtime, err := discoverSDKRuntime(ctx, c.boundary, c.identitySnapshotRequest())
	if err != nil {
		t.Fatal("SDK runtime unavailable")
	}
	common := commandContext{account: r.Account, project: r.Project, projectNumber: r.ProjectNumber}
	identity, policy, err := c.readSDKGuardedIdentity(withFreshReads(ctx), runtime, common, r)
	if err != nil || identity != common || !bytes.Equal(policy, observation.original) {
		t.Fatal("combined guarded snapshot differs from original observation")
	}
	t.Log("combined same-credential project and policy snapshot matches original observation")
	t.Log("original guard UID, creation time, etag and unconditional deny rules matched twice; no mutations or custody authorization")
}
