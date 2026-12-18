// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGoogleAddressesRejectCaseAliases(t *testing.T) {
	item := googleAddressItem("us-central1", "example-address")
	replace := func(raw, from, to string) string { return strings.Replace(raw, from, to, 1) }
	for name, pages := range map[string][]string{
		"items":               {replace(addressPage(item, ""), `"items":`, `"Items":`)},
		"addresses":           {replace(addressPage(item, ""), `"addresses":`, `"Addresses":`)},
		"token":               {replace(addressPage(item, "next"), `"nextPageToken":`, `"NextPageToken":`)},
		"unreachables":        {`{"Unreachables":[]}`},
		"name alias":          {addressPage(strings.TrimSuffix(item, "}")+`,"Name":"example-address"}`, "")},
		"region alias":        {addressPage(strings.TrimSuffix(item, "}")+`,"Region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"}`, "")},
		"warning":             {`{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"scope warning":       {`{"items":{"regions/us-central1":{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`},
		"warning code":        {`{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`},
		"conflicting warning": {`{"warning":{"code":"UNREACHABLE"},"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"late items":          {addressPage(item, "next"), `{"Items":{}}`},
	} {
		for _, location := range []string{"regional", "global"} {
			t.Run(location+"/"+name, func(t *testing.T) {
				selected := append([]string(nil), pages...)
				if location == "global" {
					change := strings.NewReplacer(`,"region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"`, "", `,"Region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"`, `,"Region":""`, `"regions/us-central1":`, `"global":`, "/regions/us-central1/addresses/", "/global/addresses/")
					for i := range selected {
						selected[i] = change.Replace(selected[i])
					}
				}
				r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				calls := addressPagesFixture(t, r, selected, nil)
				c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
				got, err := c.readAddresses(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"})
				if err == nil || len(got) != 0 || *calls != len(pages) {
					t.Fatalf("aliased address evidence accepted: rows=%d err=%v calls=%d", len(got), err, *calls)
				}
			})
		}
	}
}
