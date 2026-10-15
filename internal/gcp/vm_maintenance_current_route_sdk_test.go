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

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestClaimedOriginalVMMaintenanceCurrentRouteThroughPinnedSDK(t *testing.T) {
	b, review, now := originalMaintenanceFixture(t)
	prior, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, review), now)
	if err != nil {
		t.Fatal(err)
	}
	c, _, path := growthControllerStorageSDK(t, growthReviewFixtureInputs{basis: b, now: now})
	anchor := c.clock().UTC()
	r, s := b.recovery, b.source
	desired, err := host.RenderProvisionedPBMStorage(b.protection.Home.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	homeTarget := r.storageTarget(s)
	metadata, _ := growthRecoveryMetadata(t, r.review, r.replica)
	home := growthStorageSnapshot{growthStorageTarget: homeTarget, Schema: "GrowthRecoveryStorageV1", BucketState: growthStorageBucket{
		Name: homeTarget.Bucket, ProjectNumber: homeTarget.ProjectNumber, Generation: homeTarget.Generation,
		Metageneration: "1", CreatedAt: homeTarget.CreatedAt}, Objects: append([]RestoreObject(nil), r.originalObjects...)}
	home, _, metadata, input, receipt, _, _, _, _ := currentMaintenanceRouteFrom(t, r, home, metadata, desired.SHA256(), anchor)
	drTarget, dr, _ := maintenanceDRFixture(t, prior, anchor)
	for _, object := range home.Objects {
		if strings.Contains(object.Name, "/oplog/") && strings.HasPrefix(object.Name, homeTarget.Prefix+input.Completed.Name+"/") {
			copy := object
			copy.Bucket, copy.TimeCreated = drTarget.Bucket, anchor
			dr.Objects = append(dr.Objects, copy)
		}
	}
	slices.SortFunc(dr.Objects, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	receipt.ValidUntil = receipt.ObservedAt.Add(2 * time.Minute)
	c.evidenceTTL = 2 * time.Minute
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider fixture", err)
	}
	state.GrowthReadReplies = map[string]json.RawMessage{}
	key := func(script string, target any) string {
		return backupHash([]byte(script)) + ":" + backupHash(growthSourceJSON(t, target))
	}
	homeKey := key(sdkGrowthStorageProgram, homeTarget)
	drKey := key(sdkGrowthStorageProgram, drTarget)
	state.GrowthReadReplies[homeKey] = growthSourceJSON(t, home)
	state.GrowthReadReplies[drKey] = growthSourceJSON(t, dr)
	for _, item := range []struct {
		target growthStorageTarget
		list   growthStorageSnapshot
	}{
		{homeTarget, home}, {drTarget, dr},
	} {
		var object RestoreObject
		for _, candidate := range item.list.Objects {
			if candidate.Name == item.target.Prefix+input.Completed.Name+".pbm.json" {
				object = candidate
			}
		}
		if object.Name == "" {
			t.Fatal("missing metadata fixture")
		}
		request := restoreStorageTarget{Account: review.Account, Project: review.Project, Kind: "object", Bucket: item.target.Bucket,
			Prefix: item.target.Prefix, Name: object.Name, Generation: object.Generation}
		state.GrowthReadReplies[key(sdkRestoreStorageProgram, request)] = growthSourceJSON(t, restoreStorageReply{
			restoreStorageTarget: request, Schema: "RestoreStorageV1", Object: &object, Content: base64.StdEncoding.EncodeToString(metadata)})
	}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := c.InspectClaimedOriginalVMMaintenanceRoute(context.Background(), OriginalVMMaintenanceClaimedRouteOptions{
		Directory: s.directory, Account: review.Account, Project: review.Project, ReviewJSON: growthSourceJSON(t, review), Input: input, ByteReceipt: receipt})
	if err != nil || result.HistorySHA256 == "" || result.End != input.Window.End || result.InputSHA256 != input.SHA256() {
		t.Fatal("concrete current home/DR route", err, result)
	}
	raw, err = os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil || len(state.Events) != 0 || state.GrowthReadCounts[homeKey] != 3 || state.GrowthReadCounts[drKey] != 2 {
		t.Fatal("provider mutation or incomplete inventory bracket", err)
	}
	for _, item := range []struct {
		target growthStorageTarget
	}{{homeTarget}, {drTarget}} {
		request := restoreStorageTarget{Account: review.Account, Project: review.Project, Kind: "object", Bucket: item.target.Bucket,
			Prefix: item.target.Prefix, Name: item.target.Prefix + input.Completed.Name + ".pbm.json"}
		for _, object := range []RestoreObject{home.Objects[0], dr.Objects[0]} {
			if object.Bucket == item.target.Bucket && object.Name == request.Name {
				request.Generation = object.Generation
			}
		}
		if state.GrowthReadCounts[key(sdkRestoreStorageProgram, request)] != 1 {
			t.Fatal("exact metadata generation was not read once")
		}
	}
	counts := make(map[string]int, len(state.GrowthReadCounts))
	for key, count := range state.GrowthReadCounts {
		counts[key] = count
	}
	if _, err := c.InspectClaimedOriginalVMMaintenanceRoute(context.Background(), OriginalVMMaintenanceClaimedRouteOptions{
		Directory: s.directory, Account: "other@example.invalid", Project: review.Project, ReviewJSON: growthSourceJSON(t, review), Input: input, ByteReceipt: receipt}); err == nil {
		t.Fatal("foreign account accepted")
	}
	raw, err = os.ReadFile(path)
	var unchanged storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &unchanged) != nil || !sameGrowthRecord(unchanged.GrowthReadCounts, counts) || len(unchanged.Events) != 0 {
		t.Fatal("invalid claim caused provider work", err)
	}
}
