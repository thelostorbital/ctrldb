// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGoogleFirewallsRejectCaseAliases(t *testing.T) {
	item := googleFirewallItem("example-firewall")
	row := func(extra string) string { return strings.TrimSuffix(item, "}") + "," + extra + "}" }
	page := func(row string) string { return `{"items":[` + row + `]}` }
	for name, pages := range map[string][]string{
		"items":                {`{"Items":[` + item + `]}`},
		"token":                {`{"items":[` + item + `],"NextPageToken":"next"}`},
		"late items":           {`{"items":[` + item + `],"nextPageToken":"next"}`, `{"Items":[]}`},
		"name":                 {page(row(`"Name":"example-firewall"`))},
		"direction":            {page(row(`"Direction":"EGRESS"`))},
		"disabled":             {page(row(`"Disabled":true`))},
		"conflicting disabled": {page(row(`"disabled":true,"Disabled":false`))},
		"sources":              {page(row(`"SourceRanges":["10.0.0.0/8"]`))},
		"conflicting sources":  {page(row(`"sourceRanges":["10.0.0.0/8"],"SourceRanges":[]`))},
		"allowed":              {page(row(`"Allowed":[{"IPProtocol":"tcp","ports":["443"]}]`))},
		"protocol":             {page(row(`"allowed":[{"IpProtocol":"tcp","ports":["443"]}]`))},
		"ports":                {page(row(`"allowed":[{"IPProtocol":"tcp","Ports":["443"]}]`))},
		"conflicting ports":    {page(row(`"allowed":[{"IPProtocol":"tcp","ports":["443"],"Ports":["22"]}]`))},
		"warning":              {`{"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
		"warning code":         {`{"warning":{"Code":"NO_RESULTS_ON_PAGE"}}`},
		"conflicting warning":  {`{"warning":{"code":"UNREACHABLE"},"Warning":{"code":"NO_RESULTS_ON_PAGE"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := firewallPagesFixture(t, r, pages, nil)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
			proofs, resources, err := c.readFirewalls(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
			if err == nil || len(proofs) != 0 || len(resources) != 0 || *calls != len(pages) {
				t.Fatalf("aliased firewall evidence accepted: proofs=%d resources=%d err=%v calls=%d", len(proofs), len(resources), err, *calls)
			}
		})
	}
}
