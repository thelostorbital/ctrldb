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
	"github.com/thelostorbital/ctrldb/internal/host"
)

// Explicit read-only opt-in. Neither the manifest nor observed grants authorize
// creation, adoption, modification of IAM, or secret payload access.
func liveEscrowReadClient(t *testing.T, manifestEnv, evidenceEnv string) (*ReadClient, config.ProvisioningConfiguration, string, string) {
	t.Helper()
	path := os.Getenv(manifestEnv)
	if path == "" {
		t.Skip("live escrow observation not requested")
	}
	account, executable, output := os.Getenv("CTRLDB_LIVE_ESCROW_ACCOUNT"), os.Getenv("CTRLDB_VERIFY_SDK_PATH"), os.Getenv(evidenceEnv)
	if account == "" || executable == "" || output == "" {
		t.Fatal("explicit account, SDK and private evidence path required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("private manifest unavailable")
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal("manifest invalid")
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal("configuration invalid")
	}
	_, err = host.RenderProvisionedEscrow(configuration)
	if err != nil {
		t.Fatal("escrow profile unsupported")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	sdk := os.Getenv("CLOUDSDK_CONFIG")
	if sdk == "" {
		sdk = filepath.Join(home, ".config", "gcloud")
	}
	c, err := NewReadClient(ReadClientOptions{GcloudPath: executable, SearchPath: filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: sdk, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: 5 * time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal("read client unavailable", err)
	}
	return c, configuration, account, output
}

func TestLiveEscrowInheritance(t *testing.T) {
	c, configuration, account, output := liveEscrowReadClient(t, "CTRLDB_LIVE_ESCROW_MANIFEST", "CTRLDB_LIVE_ESCROW_EVIDENCE")
	desired, err := host.RenderProvisionedEscrow(configuration)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	got, err := c.ObserveEscrowInheritance(ctx, account, configuration)
	if err != nil {
		t.Fatal("live inheritance observation incomplete", err)
	}
	writeLiveEscrowEvidence(t, output, got.JSON())
	t.Logf("Complete repeated ancestry/policy/role observation; no inherited reader grants: %t; no mutations", got.NoReaderGrants(account, desired, time.Now().UTC()))
}

func writeLiveEscrowEvidence(t *testing.T, output string, data []byte) {
	t.Helper()
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("create-only private evidence unavailable")
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		t.Fatal("private evidence persistence incomplete")
	}
}

// Audit enablement is a separate explicit project-policy approval. This test
// only observes it; a failure never authorizes a repair or secret write.
func TestLiveEscrowAudit(t *testing.T) {
	c, configuration, account, output := liveEscrowReadClient(t, "CTRLDB_LIVE_ESCROW_AUDIT_MANIFEST", "CTRLDB_LIVE_ESCROW_AUDIT_EVIDENCE")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	got, err := c.ObserveEscrowAudit(ctx, account, configuration)
	if err != nil {
		t.Fatal("live escrow audit configuration verification failed", err)
	}
	desired, err := host.RenderProvisionedEscrow(configuration)
	if err != nil || !got.Matches(account, desired, time.Now().UTC()) {
		t.Fatal("live escrow audit evidence expired or mismatched")
	}
	writeLiveEscrowEvidence(t, output, got.JSON())
	t.Log("Complete repeated audit-policy ancestry verified; log delivery and retention unverified; no mutations")
}
