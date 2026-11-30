// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// This fixture changes only provider replies. Storage custody, permission
// evaluation, ownership acquisition and durable journals use production paths.
func growthControllerStorageSDK(t *testing.T, f growthReviewFixtureInputs) (*ReadClient, sdkRuntime, string) {
	t.Helper()
	t.Setenv("CTRLDB_EMULATION_LOG", "1") // DIAGNOSTIC: temporary
	c, sdk, _ := hostDiskReadFixture(t)
	clock := storageFactorySDKState{ClockStart: f.now, WallStart: time.Now()}
	c.clock = clock.now
	c.evidenceTTL = time.Minute
	source := f.basis.source
	consent, ok := source.approval.StorageConsent()
	if !ok {
		t.Fatal("original storage consent")
	}
	name := "deployment-storage-admission-" + source.approval.Scope().OperationID + ".creation.json"
	var creation deploymentControlCreationRecord
	var response deploymentControlResponseRecord
	if json.Unmarshal(source.files[name], &creation) != nil || json.Unmarshal(creation.Response, &response) != nil {
		t.Fatal("creation")
	}
	original, e := source.originalInitialBucket("control")
	if e != nil {
		t.Fatal(e)
	}
	scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+original.Identity.Name, string(response.Response), 0)
	released := growthOriginalReleasedLock(t, source.approval)
	descriptor := source.completion.Released
	if backupHash(released) != source.completion.ReleasedSHA256 || descriptor.Size != int64(len(released)) {
		t.Fatal("release identity")
	}
	lock, e := control.LockObjectName(source.approval.Scope().Environment)
	if e != nil {
		t.Fatal(e)
	}
	var sum [4]byte
	binary.BigEndian.PutUint32(sum[:], descriptor.CRC32C)
	metadata := map[string]any{"bucket": original.Identity.Name, "name": lock.String(), "generation": strconv.FormatUint(descriptor.Generation, 10), "metageneration": "1", "size": strconv.Itoa(len(released)), "crc32c": base64.StdEncoding.EncodeToString(sum[:]), "timeCreated": descriptor.TimeCreated.Format(time.RFC3339Nano), "contentType": "application/json"}
	state := storageFactorySDKState{ClockStart: clock.ClockStart, WallStart: clock.WallStart, SDK: sdk, Guard: consent.GuardPolicy, Buckets: map[string]json.RawMessage{original.Identity.Name: response.Response}, Created: map[string]bool{original.Identity.Name: true}, Lock: metadata}
	pinned := objectURL(original.Identity.Name, lock.String()) + "#" + strconv.FormatUint(descriptor.Generation, 10)
	scriptResponse(t, sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(released), 0)
	path := filepath.Join(t.TempDir(), "provider.json")
	if e := os.WriteFile(path, growthSourceJSON(t, state), 0600); e != nil {
		t.Fatal(e)
	}
	runtime := installStorageFactorySDK(t, c, sdk, path)
	// Production always selects explicit ADC: every provider operation uses
	// its official Go client against this synthetic provider.
	attachGrowthCompositeGoogle(t, c, path, source.inputs.Account, source.inputs.Project)
	return c, runtime, path
}

func TestDeploymentDiskGrowthAcquiresReleasedOriginalStorageThroughSDK(t *testing.T) {
	f := growthReviewFixture(t)
	proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := proposal.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, f.basis.source.inputs.Account, digest, proposal.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	c, runtime, path := growthControllerStorageSDK(t, f)
	growthControllerCostSDK(t, f, path)
	storage, err := openReleasedDeploymentStorage(c, approval, f.basis.source.directory)
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: approval.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	owner, err := acquireReleasedDeploymentOwnership(context.Background(), storage, runtime, holder, "v0.0.0-test")
	if err != nil {
		t.Fatal("concrete growth ownership", err)
	}
	defer func() { _ = owner.manager.Stop(context.Background()) }()
	if _, err := owner.binding.Observe(context.Background()); err != nil {
		t.Fatal("owner observation", err)
	}
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	if len(state.Events) == 0 {
		t.Fatal("missing acquisition write")
	}
	for _, event := range state.Events {
		if event != "renew" {
			t.Fatal("unexpected provider mutation", event)
		}
	}
	for _, entry := range f.basis.storage {
		if entry.Profile.ResourceID != "control" {
			continue
		}
		key := backupHash([]byte(sdkRetentionStorageProgram)) + ":" + backupHash(growthSourceJSON(t, entry.Target))
		snapshot, err := parseRetentionStorage(state.GrowthReadReplies[key], entry.Target, c.clock().UTC())
		if err != nil || len(snapshot.Objects) != len(state.Events)+1 {
			t.Fatal("retained ownership generations missing from cost inventory", err)
		}
		for i, object := range snapshot.Objects {
			if object.live() != (i == len(snapshot.Objects)-1) {
				t.Fatal("incorrect live ownership generation")
			}
		}
		if snapshot.Objects[len(snapshot.Objects)-1].Generation != state.Lock["generation"] {
			t.Fatal("cost inventory is not current with held lock")
		}
	}
}
