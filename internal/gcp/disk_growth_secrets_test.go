// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDiskGrowthSecretsBracketsInventoriesAndEnforcesFloor(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	targets := growthOriginalSecretRecords(t, source)
	if _, err := source.originalSecrets(); err != nil {
		t.Fatal(err)
	}
	metadata, versions := map[string][]byte{}, map[string][]byte{}
	var total int64
	for _, target := range targets {
		kind := target.Identity.Key
		if !strings.HasPrefix(kind, "access-") {
			kind = "escrow-" + kind
		}
		prefix := "deployment-" + kind + "-" + approval.Scope().OperationID + "-" + kind
		var result growthCreationResult
		if json.Unmarshal(source.files[prefix+".result.json"], &result) != nil {
			t.Fatal("fixture result")
		}
		metadata[target.Identity.Name] = result.Response
		var replicas []map[string]string
		for _, region := range target.Regions {
			replicas = append(replicas, map[string]string{"location": region})
		}
		var rows []map[string]any
		for i, state := range []string{"ENABLED", "DISABLED"} {
			id := "1"
			if i == 1 {
				id = "2"
			}
			rows = append(rows, map[string]any{"name": target.Identity.Name + "/versions/" + id, "createTime": target.Identity.CreatedAt, "state": state, "etag": `"fictional-version"`, "replicationStatus": map[string]any{"userManaged": map[string]any{"replicas": replicas}}})
		}
		versions[target.Identity.Name] = growthSourceJSON(t, rows)
		total += 2 * int64(len(target.Regions))
	}
	for _, fault := range []string{"none", "identity before", "identity after", "metadata error", "versions error", "missing versions", "version drift", "metadata drift", "replacement", "expire", "clock reversal", "cancel before", "cancel during", "source changed"} {
		t.Run(fault, func(t *testing.T) {
			copySource := *source
			copySource.files = map[string][]byte{}
			for k, v := range source.files {
				copySource.files[k] = v
			}
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			identities, metas, lists := 0, 0, 0
			result, err := observeGrowthSecrets(ctx, &copySource, func() time.Time { return at }, time.Minute, growthSecretReads{
				identity: func(context.Context) (string, error) {
					identities++
					if fault == "identity before" || fault == "identity after" && identities == 2 {
						return "999", nil
					}
					return source.number, nil
				},
				metadata: func(_ context.Context, target growthSecretTarget) ([]byte, error) {
					metas++
					raw := metadata[target.Identity.Name]
					if fault == "metadata error" {
						return nil, errors.New("synthetic")
					}
					if fault == "metadata drift" && metas > len(targets) {
						raw = []byte(strings.Replace(string(raw), "fictional-secret", "changed-secret", 1))
					}
					if fault == "replacement" {
						raw = []byte(strings.Replace(string(raw), target.Identity.CreatedAt.Format(time.RFC3339Nano), target.Identity.CreatedAt.Add(time.Second).Format(time.RFC3339Nano), 1))
					}
					return raw, nil
				},
				versions: func(_ context.Context, target growthSecretTarget) ([]byte, error) {
					lists++
					raw := versions[target.Identity.Name]
					if fault == "versions error" {
						return nil, errors.New("synthetic")
					}
					if fault == "missing versions" {
						raw = []byte("null")
					}
					if fault == "version drift" && lists > len(targets) {
						raw = []byte(strings.Replace(string(raw), "DISABLED", "ENABLED", 1))
					}
					if fault == "expire" {
						at = now.Add(time.Minute)
					}
					if fault == "clock reversal" {
						at = now.Add(-time.Nanosecond)
					}
					if fault == "cancel during" {
						cancel()
					}
					if fault == "source changed" {
						delete(copySource.files, "deployment-approval-"+approval.Scope().OperationID+".json")
					}
					return raw, nil
				},
			})
			if fault != "none" {
				if err == nil || len(result.JSON()) != 0 {
					t.Fatal("invalid observation accepted", fault)
				}
				return
			}
			if err != nil || identities != 2 || metas != 2*len(targets) || lists != metas || result.billableReplicas != total || !result.coveredBy(source, total, now) {
				t.Fatal("complete observation", err, identities, metas, lists, result.billableReplicas)
			}
			if result.coveredBy(source, total-1, now) || result.coveredBy(source, total, now.Add(time.Minute)) || result.coveredBy(source, total, now.Add(-time.Nanosecond)) {
				t.Fatal("underestimated or stale floor accepted")
			}
			raw := result.JSON()
			raw[0] ^= 1
			if result.JSON()[0] != '{' {
				t.Fatal("receipt alias")
			}
			result.billableReplicas = 0
			if result.coveredBy(source, 0, now) {
				t.Fatal("initial replica floor omitted")
			}
		})
	}
}
