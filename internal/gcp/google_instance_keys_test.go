// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGoogleInstancesRejectCaseAliases(t *testing.T) {
	item := googleInstanceItem("us-central1-a", "example-instance")
	replace := func(raw, from, to string) string { return strings.Replace(raw, from, to, 1) }
	for name, pages := range map[string][]string{
		"items":               {replace(instancePage(item, ""), `"items":`, `"Items":`)},
		"instances":           {replace(instancePage(item, ""), `"instances":`, `"Instances":`)},
		"token":               {replace(instancePage(item, "next"), `"nextPageToken":`, `"NextPageToken":`)},
		"unreachables":        {`{"Unreachables":[]}`},
		"name alias":          {instancePage(strings.TrimSuffix(item, "}")+`,"Name":"example-instance"}`, "")},
		"zone alias":          {instancePage(strings.TrimSuffix(item, "}")+`,"Zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"}`, "")},
		"warning":             {`{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"scope warning":       {`{"items":{"zones/us-central1-a":{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`},
		"warning code":        {`{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`},
		"conflicting warning": {`{"warning":{"code":"UNREACHABLE"},"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"late items":          {instancePage(item, "next"), `{"Items":{}}`},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := instancePagesFixture(t, r, pages, nil)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
			got, err := c.readInstances(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"})
			if err == nil || len(got) != 0 || *calls != len(pages) {
				t.Fatalf("aliased instance evidence accepted: rows=%d err=%v calls=%d", len(got), err, *calls)
			}
		})
	}
}
