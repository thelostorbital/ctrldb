// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"testing"
	"time"
)

func TestGoogleStorageProjectionRejectsCaseAliases(t *testing.T) {
	for _, test := range []struct{ name, service, page string }{
		{"secret mixed name", "secret", `{"secrets":[{"name":"projects/123456789/secrets/expected-secret","Name":"projects/123456789/secrets/foreign-secret"}]}`},
		{"secret hidden rows", "secret", `{"Secrets":[{"name":"projects/123456789/secrets/expected-secret"}]}`},
		{"secret hidden continuation", "secret", `{"secrets":[],"NextPageToken":"hidden"}`},
		{"secret mixed continuation", "secret", `{"secrets":[],"nextPageToken":"","NextPageToken":"hidden"}`},
		{"bucket hidden rows", "bucket", `{"Items":[` + googleBucketItem("expected-bucket") + `]}`},
		{"bucket alias continuation", "bucket", `{"items":[],"NextPageToken":""}`},
		{"bucket mixed continuation", "bucket", `{"items":[],"nextPageToken":"hidden","NextPageToken":""}`},
		{"bucket mixed name", "bucket", `{"items":[{"name":"expected-bucket","Name":"foreign-bucket","location":"US-CENTRAL1"}]}`},
		{"bucket mixed location", "bucket", `{"items":[{"name":"expected-bucket","location":"US-CENTRAL1","Location":"EU"}]}`},
		{"bucket mixed generation", "bucket", `{"items":[{"name":"expected-bucket","location":"US-CENTRAL1","generation":"123","Generation":"456"}]}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			var err error
			var count int
			if test.service == "secret" {
				calls := secretPagesFixture(t, r, []string{test.page}, nil)
				rows, e := c.readSecrets(context.Background(), common)
				err, count = e, len(rows)
				if *calls != 1 {
					t.Fatal("retry")
				}
			} else {
				calls := bucketPagesFixture(t, r, []string{test.page}, nil)
				rows, e := c.readBuckets(context.Background(), common)
				err, count = e, len(rows)
				if *calls != 1 {
					t.Fatal("retry")
				}
			}
			if err == nil || count != 0 {
				t.Fatalf("case-aliased provider evidence accepted: rows=%d error=%v", count, err)
			}
		})
	}
}
