// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

// The separately ledgered host has no cloud service account. The reviewed
// manifest must disable PITR: this probe inserts configuration only, and never
// establishes bucket protection, backup success or controller acceptance.
func nativeStorageConfiguration(t *testing.T, request Request) host.PBMStorageConfiguration {
	t.Helper()
	raw := nativeEngineInput(t, "CTRLDB_NATIVE_STORAGE_MANIFEST", 1<<20)
	document, err := config.DecodeManifestEnvelope(raw)
	if err != nil {
		t.Fatal("native storage manifest decode", err)
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil || configuration.Revision() != request.ManifestSHA256 || configuration.Project() != request.Project || configuration.Zone() != request.Zone {
		t.Fatal("native storage manifest differs from reviewed target")
	}
	desired, err := host.RenderProvisionedPBMStorage(configuration)
	if err != nil {
		t.Fatal("native storage configuration", err)
	}
	var wire struct {
		PITR struct {
			Enabled bool `json:"enabled"`
		} `json:"pitr"`
	}
	if json.Unmarshal(desired.JSON(), &wire) != nil || wire.PITR.Enabled {
		t.Fatal("native storage probe requires disabled PITR")
	}
	return desired
}

func nativeStorageSteps(t *testing.T, ctx context.Context, initialized *InitializedHost, desired host.PBMStorageConfiguration, public ed25519.PublicKey, signer ed25519.PrivateKey) {
	t.Helper()
	c := initialized.pbm.inputs.inputs.claim
	r := c.record.Request
	request := PBMStorageProtectionRequest{c.Digest(), initialized.pbm.authority.running.Creation.ContainerID, r.Project, r.Zone, r.InstanceID, r.ManifestSHA256, desired.SHA256(), r.ExpiresAt}
	var chain PBMStorageStepChain
	for _, step := range PBMStorageSteps() {
		now := time.Now().UTC()
		until := now.Add(40 * time.Second)
		if r.ExpiresAt.Before(until) {
			until = r.ExpiresAt
		}
		// Explicit diagnostic fixture, never represented as observed GCP
		// protections. Each signature binds this step and its real predecessor.
		p := PBMStorageStepProtectionPermit{"HostPBMStorageStepProtectionV1", PBMStorageProtectionPermit{"HostPBMStorageProtectionV1", request, nativeHash([]byte("native-host-only-storage-fixture:" + step)), now, until}, step, chain.PreviousReceiptSHA256()}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		permit, err := VerifyPBMStorageStepPermit(public, raw, ed25519.Sign(signer, raw), now)
		if err != nil || chain.ValidateNextPermit(permit, desired, request, r.PBMControllerKeySHA256, now) != nil {
			t.Fatal("native storage fixture permit rejected", step)
		}
		started := time.Now()
		receipt, stepErr := initialized.StorageStep(ctx, desired, permit)
		t.Logf("native PBM storage step: step=%s elapsed=%s complete=%t failureStage=%s", step, time.Since(started), receipt.Complete, receipt.FailureStage)
		// Preserve failure progress too; never retry an ambiguous insert.
		if err := writeStageRecord(c.root, "native.storage."+step+".json", receipt); err != nil {
			t.Fatal(err)
		}
		if stepErr != nil {
			t.Fatal("native storage step failed", step, stepErr)
		}
		raw, err = json.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		chain, err = chain.AcceptReceipt(permit, raw, desired, request, r.PBMControllerKeySHA256, time.Now().UTC())
		if err != nil {
			t.Fatal("native storage receipt rejected", step, err)
		}
		if step != "seal" && chain.FinalStorageReceipt() != (PBMStorageReceipt{}) {
			t.Fatal("native storage completed early")
		}
	}
	if !chain.Complete() || chain.FinalStorageReceipt() == (PBMStorageReceipt{}) {
		t.Fatal("native storage seal incomplete")
	}
	t.Log("native seven-step storage configuration verified; provider protections, backups and CLI acceptance remain unverified")
}

// Validate a reviewed native manifest locally before creating a disposable VM.
func TestNativeStorageManifestConfiguration(t *testing.T) {
	if os.Getenv("CTRLDB_NATIVE_STORAGE_MANIFEST") == "" {
		t.Skip("requires reviewed native storage manifest")
	}
	desired := nativeStorageConfiguration(t, Request{ManifestSHA256: os.Getenv("CTRLDB_NATIVE_MANIFEST_SHA256"), Project: os.Getenv("CTRLDB_NATIVE_PROJECT"), Zone: os.Getenv("CTRLDB_NATIVE_ZONE")})
	if desired.SHA256() == "" {
		t.Fatal("empty native storage configuration")
	}
}
