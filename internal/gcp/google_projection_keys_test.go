// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"testing"
	"time"
)

func TestGoogleJobProjectionRejectsCaseAliases(t *testing.T) {
	for _, test := range []struct{ name, service, page string }{
		{"scheduler mixed name", "scheduler", `{"jobs":[{"name":"projects/example-project/locations/us-central1/jobs/expected-job","Name":"projects/example-project/locations/us-central1/jobs/foreign-job"}]}`},
		{"scheduler hidden jobs", "scheduler", `{"Jobs":[{"name":"projects/example-project/locations/us-central1/jobs/expected-job"}]}`},
		{"scheduler hidden continuation", "scheduler", `{"jobs":[],"NextPageToken":"hidden"}`},
		{"scheduler mixed continuation", "scheduler", `{"jobs":[],"nextPageToken":"","NextPageToken":"hidden"}`},
		{"run mixed name", "run", `{"items":[{"metadata":{"name":"expected-job","Name":"foreign-job"}}]}`},
		{"run alias items", "run", `{"Items":[{"metadata":{"name":"expected-job"}}]}`},
		{"run mixed metadata", "run", `{"items":[{"metadata":{"name":"expected-job"},"Metadata":{"name":"foreign-job"}}]}`},
		{"run alias continuation", "run", `{"metadata":{"Continue":""}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: runTestClock}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
			var err error
			var count int
			if test.service == "scheduler" {
				calls := schedulerJobPagesFixture(t, r, []string{test.page}, nil)
				rows, e := c.readSchedulerJobs(context.Background(), common)
				err = e
				count = len(rows)
				if *calls != 1 {
					t.Fatal("retry")
				}
			} else {
				calls := runJobPagesFixture(t, r, []string{test.page}, nil)
				rows, e := c.readRunJobs(context.Background(), common)
				err = e
				count = len(rows)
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
