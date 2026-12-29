// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGoogleSnapshotsRejectCaseAliases(t *testing.T) {
	item := googleSnapshotItem("first-snapshot")
	for name, pages := range map[string][]string{
		"hidden items":        {`{"Items":[` + item + `]}`},
		"hidden continuation": {`{"items":[` + item + `],"NextPageToken":"hidden"}`},
		"warning alias":       {`{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"warning code alias":  {`{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`},
		"conflicting warning": {`{"warning":{"code":"UNREACHABLE"},"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"late hidden items":   {`{"items":[` + item + `],"nextPageToken":"next"}`, `{"Items":[]}`},
		"name alias":          {`{"items":[` + strings.TrimSuffix(item, "}") + `,"Name":"first-snapshot"}]}`},
		"selfLink alias":      {`{"items":[` + strings.Replace(item, `"selfLink":`, `"SelfLink":`, 1) + `]}`},
	} {
		t.Run(name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := snapshotPagesFixture(t, reader, pages, nil)
			c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
			got, err := c.readSnapshots(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
			if err == nil || len(got) != 0 || *calls != len(pages) {
				t.Fatalf("aliased snapshot evidence accepted: rows=%d err=%v calls=%d", len(got), err, *calls)
			}
		})
	}
}
