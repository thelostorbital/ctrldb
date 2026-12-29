// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGoogleRoutersRejectCaseAliases(t *testing.T) {
	item := googleRouterItem("us-central1", "example-router")
	nat := strings.TrimSuffix(item, "}") + `,"nats":[{"name":"example-nat"}]}`
	replace := func(raw, from, to string) string { return strings.Replace(raw, from, to, 1) }
	for name, pages := range map[string][]string{
		"items":               {replace(routerPage(item, ""), `"items":`, `"Items":`)},
		"routers":             {replace(routerPage(item, ""), `"routers":`, `"Routers":`)},
		"token":               {replace(routerPage(item, "next"), `"nextPageToken":`, `"NextPageToken":`)},
		"unreachables":        {`{"Unreachables":[]}`},
		"hidden NAT":          {replace(routerPage(nat, ""), `"nats":`, `"Nats":`)},
		"conflicting NAT":     {routerPage(strings.TrimSuffix(item, "}")+`,"nats":[{"name":"example-nat"}],"Nats":[]}`, "")},
		"name alias":          {routerPage(strings.TrimSuffix(item, "}")+`,"Name":"example-router"}`, "")},
		"region alias":        {routerPage(strings.TrimSuffix(item, "}")+`,"Region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"}`, "")},
		"NAT name alias":      {routerPage(replace(nat, `"name":"example-nat"`, `"name":"example-nat","Name":"example-nat"`), "")},
		"warning":             {`{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"scope warning":       {`{"items":{"regions/us-central1":{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`},
		"warning code":        {`{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`},
		"conflicting warning": {`{"warning":{"code":"UNREACHABLE"},"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"late items":          {routerPage(item, "next"), `{"Items":{}}`},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := routerPagesFixture(t, r, pages, nil)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
			got, err := c.readRouters(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"})
			if err == nil || len(got) != 0 || *calls != len(pages) {
				t.Fatalf("aliased router evidence accepted: rows=%d err=%v calls=%d", len(got), err, *calls)
			}
		})
	}
}
