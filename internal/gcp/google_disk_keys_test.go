// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGoogleDisksRejectCaseAliases(t *testing.T) {
	item := googleDiskItem("us-central1-a", "example-disk")
	replace := func(raw, from, to string) string { return strings.Replace(raw, from, to, 1) }
	for name, pages := range map[string][]string{
		"items":               {replace(diskPage(item, ""), `"items":`, `"Items":`)},
		"disks":               {replace(diskPage(item, ""), `"disks":`, `"Disks":`)},
		"token":               {replace(diskPage(item, "next"), `"nextPageToken":`, `"NextPageToken":`)},
		"unreachables":        {`{"Unreachables":[]}`},
		"name alias":          {diskPage(strings.TrimSuffix(item, "}")+`,"Name":"example-disk"}`, "")},
		"zone alias":          {diskPage(strings.TrimSuffix(item, "}")+`,"Zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"}`, "")},
		"warning":             {`{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"scope warning":       {`{"items":{"zones/us-central1-a":{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`},
		"warning code":        {`{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`},
		"conflicting warning": {`{"warning":{"code":"UNREACHABLE"},"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"late items":          {diskPage(item, "next"), `{"Items":{}}`},
	} {
		for _, location := range []string{"zonal", "regional"} {
			t.Run(location+"/"+name, func(t *testing.T) {
				selected := append([]string(nil), pages...)
				if location == "regional" {
					replaceLocation := strings.NewReplacer("zones/us-central1-a", "regions/us-central1", `"zone":`, `"region":`, `"Zone":`, `"Region":`)
					for i := range selected {
						selected[i] = replaceLocation.Replace(selected[i])
					}
				}
				r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				calls := diskPagesFixture(t, r, selected, nil)
				c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
				got, err := c.readDisks(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"})
				if err == nil || len(got) != 0 || *calls != len(pages) {
					t.Fatalf("aliased disk evidence accepted: rows=%d err=%v calls=%d", len(got), err, *calls)
				}
			})
		}
	}
}
