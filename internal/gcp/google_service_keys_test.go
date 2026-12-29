// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGoogleServicesRejectCaseAliasesBeforeMapping(t *testing.T) {
	item := googleServiceItem("compute.googleapis.com")
	for _, test := range []struct {
		name  string
		pages []string
	}{
		{"hidden services", []string{`{"Services":[` + item + `]}`}},
		{"unicode alias", []string{`{"ſervices":[` + item + `]}`}},
		{"hidden continuation", []string{`{"services":[` + item + `],"NextPageToken":"hidden"}`}},
		{"mixed continuation", []string{`{"services":[],"nextPageToken":"","NextPageToken":"hidden"}`}},
		{"mixed name", []string{`{"services":[` + strings.Replace(item, `"name":`, `"Name":"projects/123456789/services/compute.googleapis.com","name":`, 1) + `]}`}},
		{"mixed parent", []string{`{"services":[` + strings.Replace(item, `"parent":`, `"Parent":"projects/123456789","parent":`, 1) + `]}`}},
		{"mixed config", []string{`{"services":[` + strings.Replace(item, `"config":`, `"Config":{"name":"compute.googleapis.com"},"config":`, 1) + `]}`}},
		{"nested name", []string{`{"services":[` + strings.Replace(item, `"config":{"name":`, `"config":{"Name":"compute.googleapis.com","name":`, 1) + `]}`}},
		{"mixed state", []string{`{"services":[` + strings.Replace(item, `"state":`, `"State":"ENABLED","state":`, 1) + `]}`}},
		{"late hidden services", []string{`{"services":[` + item + `],"nextPageToken":"next"}`, `{"Services":[` + googleServiceItem("iam.googleapis.com") + `]}`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := servicePagesFixture(t, r, test.pages, nil)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
			got, err := c.readAPIs(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, []string{"compute.googleapis.com", "iam.googleapis.com"})
			if err == nil || len(got) != 0 || *calls != len(test.pages) {
				t.Fatalf("aliased service evidence mapped to API states: count=%d err=%v calls=%d", len(got), err, *calls)
			}
		})
	}
}
