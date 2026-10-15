// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func growthControllerCostSDK(t *testing.T, f growthReviewFixtureInputs, path string) growthMonthlyWorkload {
	t.Helper()
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	source := f.basis.source
	state.PricingPages = map[string]json.RawMessage{}
	state.GrowthReadReplies = map[string]json.RawMessage{}
	u, _ := growthMonthlyWorkloadForSource(t, source, f.now)
	u.Backup.StartingHomeBytes, u.Backup.StartingDRBytes = 1<<20, 1<<20
	for kind, usage := range u.Storage {
		usage.LiveBytes = 1 << 20
		if kind == "control" {
			usage.NoncurrentBytes = 1 << 20
		}
		if kind == "backup" || kind == "dr-backup" {
			usage.LiveBytes += u.CopyBytes
		}
		u.Storage[kind] = usage
	}
	_, _ = growthMonthlyCatalogFixture(t, source, u, f.month, f.now, state.PricingPages)
	for _, entry := range f.basis.storage {
		target := entry.Target
		_, snapshot, _ := retentionStorageFixture()
		snapshot.retentionStorageTarget = target
		snapshot.BucketState = retentionBucket{Name: target.Bucket, Generation: target.Generation, ProjectNumber: target.ProjectNumber, Metageneration: "1", CreatedAt: target.CreatedAt, Location: entry.Profile.Location, StorageClass: "STANDARD", Versioning: true, SoftDeleteSeconds: "2592000"}
		snapshot.Objects = []retentionObject{}
		// Keep the rehearsed backup in both cost inventories, so the cost fixture
		// never pretends recovery objects consume no retained storage.
		if entry.Profile.ResourceID == "backup" || entry.Profile.ResourceID == "dr-backup" {
			for _, o := range f.basis.recovery.originalObjects {
				snapshot.Objects = append(snapshot.Objects, retentionObject{Name: o.Name, Size: o.Size, CRC32C: o.CRC32C, Generation: o.Generation, Metageneration: "1", TimeCreated: o.TimeCreated.Format(time.RFC3339Nano), StorageClass: "STANDARD"})
			}
		}
		if entry.Profile.ResourceID == "control" {
			m := state.Lock
			snapshot.Objects = append(snapshot.Objects, retentionObject{Name: m["name"].(string), Size: m["size"].(string), CRC32C: m["crc32c"].(string), Generation: m["generation"].(string), Metageneration: "1", TimeCreated: m["timeCreated"].(string), StorageClass: "STANDARD"})
		}
		request := growthSourceJSON(t, target)
		state.GrowthReadReplies[backupHash([]byte(sdkRetentionStorageProgram))+":"+backupHash(request)] = growthSourceJSON(t, snapshot)
	}
	for _, target := range f.basis.secrets {
		kind := target.Identity.Key
		if !strings.HasPrefix(kind, "access-") {
			kind = "escrow-" + kind
		}
		prefix := "deployment-" + kind + "-" + source.approval.Scope().OperationID + "-" + kind
		var result growthCreationResult
		if json.Unmarshal(source.files[prefix+".result.json"], &result) != nil {
			t.Fatal("secret creation")
		}
		id := strings.TrimPrefix(target.Identity.Name, "projects/"+source.inputs.Project+"/secrets/")
		scriptResponse(t, state.SDK, "secrets_describe_"+id, string(result.Response), 0)
		var replicas []map[string]string
		for _, region := range target.Regions {
			replicas = append(replicas, map[string]string{"location": region})
		}
		versions := growthSourceJSON(t, []map[string]any{{"name": target.Identity.Name + "/versions/1", "createTime": target.Identity.CreatedAt, "state": "ENABLED", "etag": `"fictional-version"`, "replicationStatus": map[string]any{"userManaged": map[string]any{"replicas": replicas}}}})
		scriptResponse(t, state.SDK, "secrets_versions_list_"+id, string(versions), 0)
	}
	router := f.basis.router
	scriptResponse(t, state.SDK, "compute_routers_describe_"+router.submission.routerID, string(router.router), 0)
	ips := growthSourceJSON(t, map[string]any{"result": []any{map[string]any{"natName": router.natName, "natIpInfoMappings": []any{map[string]string{"natIp": "203.0.113.11", "usage": "UNUSED", "mode": "AUTO"}}}}})
	scriptResponse(t, state.SDK, "compute_routers_get-nat-ip-info_"+router.submission.routerID, string(ips), 0)
	var plan struct{ PricingShape observation.MachineType }
	if json.Unmarshal(source.plan.JSON(), &plan) != nil {
		t.Fatal("machine")
	}
	m := plan.PricingShape
	machines := growthSourceJSON(t, []map[string]any{{"name": m.Name, "zone": "projects/" + source.inputs.Project + "/zones/" + m.Zone, "guestCpus": m.GuestCPUs, "memoryMb": m.MemoryMiB, "isSharedCpu": m.SharedCPU, "selfLink": m.ProviderID}})
	scriptResponse(t, state.SDK, "compute_machine-types_list", string(machines), 0)
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	return u
}

// Conditional lock writes create retained generations in the versioned control
// bucket. Keep subsequent cost reads consistent with that provider mutation.
func growthControllerRetainLock(t *testing.T, state *storageFactorySDKState, metadata map[string]any) {
	t.Helper()
	for key, raw := range state.GrowthReadReplies {
		if !strings.HasPrefix(key, backupHash([]byte(sdkRetentionStorageProgram))+":") {
			continue
		}
		var snapshot retentionStorage
		if json.Unmarshal(raw, &snapshot) != nil {
			t.Fatal("retention fixture")
		}
		if snapshot.Bucket != metadata["bucket"] {
			continue
		}
		found := 0
		for i := range snapshot.Objects {
			o := &snapshot.Objects[i]
			if o.Name == metadata["name"] && o.live() {
				if state.Lock == nil || o.Generation != state.Lock["generation"] {
					t.Fatal("retention inventory lost previous lock generation")
				}
				o.TimeDeleted = metadata["timeCreated"].(string)
				found++
			}
		}
		if found != 1 {
			t.Fatal("retention inventory has no unique live lock")
		}
		snapshot.Objects = append(snapshot.Objects, retentionObject{Name: metadata["name"].(string), Size: metadata["size"].(string), CRC32C: metadata["crc32c"].(string), Generation: metadata["generation"].(string), Metageneration: "1", TimeCreated: metadata["timeCreated"].(string), StorageClass: "STANDARD"})
		state.GrowthReadReplies[key] = growthSourceJSON(t, snapshot)
	}
}

func growthControllerRecoverySDK(t *testing.T, f growthReviewFixtureInputs, path string) (string, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	r := f.basis.recovery
	target := r.storageTarget(f.basis.source)
	objects := append([]RestoreObject(nil), r.originalObjects...)
	slices.SortFunc(objects, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	snapshot := growthStorageSnapshot{growthStorageTarget: target, Schema: "GrowthRecoveryStorageV1", BucketState: growthStorageBucket{Name: target.Bucket, ProjectNumber: target.ProjectNumber, Generation: target.Generation, Metageneration: "1", CreatedAt: target.CreatedAt}, Objects: objects}
	if _, err := parseGrowthStorage(growthSourceJSON(t, snapshot), target, f.now); err != nil {
		t.Fatal("recovery snapshot", err)
	}
	listingKey := backupHash([]byte(sdkGrowthStorageProgram)) + ":" + backupHash(growthSourceJSON(t, target))
	state.GrowthReadReplies[listingKey] = growthSourceJSON(t, snapshot)
	metadata, _ := growthRecoveryMetadata(t, r.review, r.replica)
	var object RestoreObject
	for _, o := range objects {
		if o.Name == r.review.Backup.MetadataObject {
			object = o
		}
	}
	request := restoreStorageTarget{Account: r.review.Account, Project: r.review.Project, Kind: "object", Bucket: target.Bucket, Prefix: target.Prefix, Name: object.Name, Generation: object.Generation}
	objectKey := backupHash([]byte(sdkRestoreStorageProgram)) + ":" + backupHash(growthSourceJSON(t, request))
	state.GrowthReadReplies[objectKey] = growthSourceJSON(t, restoreStorageReply{restoreStorageTarget: request, Schema: "RestoreStorageV1", Object: &object, Content: base64.StdEncoding.EncodeToString(metadata)})
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	return listingKey, objectKey
}

func TestDeploymentDiskGrowthFreshCostAndRecoveryThroughSDK(t *testing.T) {
	f := growthReviewFixture(t)
	c, runtime, path := growthControllerStorageSDK(t, f)
	u := growthControllerCostSDK(t, f, path)
	listingKey, objectKey := growthControllerRecoverySDK(t, f, path)
	monthly, err := c.readDiskGrowthMonthlyCost(context.Background(), f.basis.source, u, f.basis.source.data.SizeGiB, f.next, f.month)
	if err != nil {
		t.Fatal("concrete growth monthly cost", err)
	}
	if _, err := prepareDiskGrowthCostReview(f.basis.source, monthly, f.basis.source.data.SizeGiB, f.next, c.clock().UTC()); err != nil {
		t.Fatal("unusable concrete cost", err)
	}
	available, err := c.readDiskGrowthAvailability(context.Background(), runtime, f.basis.source, f.basis.recovery)
	if err != nil || available.RecoverySHA256 != f.basis.recovery.digest || len(available.Route.Files) == 0 {
		t.Fatal("concrete recovery availability", err)
	}
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil || len(state.Events) != 0 || state.PricingReads == 0 {
		t.Fatal("cost provider reads or unexpected mutation", err)
	}
	if len(state.GrowthReadCounts) != 6 || state.GrowthReadCounts[listingKey] != 2 || state.GrowthReadCounts[objectKey] != 1 {
		t.Fatal("missing original bucket inventory")
	}
	for key, count := range state.GrowthReadCounts {
		if key != objectKey && count != 2 {
			t.Fatal("bucket inventory was not bracketed", count)
		}
	}
}
