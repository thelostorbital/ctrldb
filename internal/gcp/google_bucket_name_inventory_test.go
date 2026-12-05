// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"testing"
)

func TestGoogleBucketNameInventoryReadsBothListingsCompletely(t *testing.T) {
	target := bucketNameInventoryTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789", Name: "example-project-ctrldb-audit"}
	reader, requests, _ := drTransferReaderFixture(t, []drReply{
		{200, `{"items":[{"name":"example-project-ctrldb-audit-2","generation":"5","projectNumber":"123456789"}],"nextPageToken":"n"}`},
		{200, `{}`},
		{200, `{"unreachable":[]}`},
	})
	raw, err := reader.bucketNameInventory(context.Background(), target)
	if err != nil || parseBucketNameAbsence(raw, target) != nil {
		t.Fatalf("%s %v", raw, err)
	}
	live, soft := (*requests)[0].URL.Query(), (*requests)[2].URL.Query()
	if (*requests)[0].URL.Path != "/storage/v1/b" || live.Get("project") != "example-project" || live.Get("prefix") != target.Name || live.Get("softDeleted") != "false" || soft.Get("softDeleted") != "true" || live.Get("returnPartialSuccess") != "false" || live.Get("maxResults") != "100" || live.Get("fields") != bucketNameInventoryFields || (*requests)[1].URL.Query().Get("pageToken") != "n" {
		t.Fatal("listing changed", (*requests)[0].URL)
	}
	// An exact-name incarnation is reported (and so refuses absence).
	reader, _, _ = drTransferReaderFixture(t, []drReply{{200, `{}`}, {200, `{"items":[{"name":"example-project-ctrldb-audit","generation":"9","projectNumber":"123456789"}]}`}})
	if raw, err := reader.bucketNameInventory(context.Background(), target); err != nil || parseBucketNameAbsence(raw, target) == nil {
		t.Fatalf("soft-deleted incarnation hidden %s %v", raw, err)
	}
	for name, replies := range map[string][]drReply{
		"unreachable":     {{200, `{"unreachable":["us-east1"]}`}},
		"foreign project": {{200, `{"items":[{"name":"example-project-ctrldb-audit-x","generation":"1","projectNumber":"999"}]}`}},
		"partial item":    {{200, `{"items":[{"name":"example-project-ctrldb-audit-x","generation":"1"}]}`}},
		"repeated token":  {{200, `{"nextPageToken":"t"}`}, {200, `{"nextPageToken":"t"}`}},
		"denied":          {{403, `{"error":{"code":403}}`}},
	} {
		t.Run(name, func(t *testing.T) {
			reader, _, _ := drTransferReaderFixture(t, replies)
			if raw, err := reader.bucketNameInventory(context.Background(), target); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
}
