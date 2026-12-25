// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestGoogleServicesTracePreservesLogicalCallsAndPrivacy(t *testing.T) {
	for _, fault := range []string{"success", "denied", "late denial", "canceled", "canceled during read", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			path := enableTestProviderTrace(t)
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			pages := []string{`{"services":[` + googleServiceItem("compute.googleapis.com") + `],"nextPageToken":"next"}`, `{"services":[]}`}
			var statuses []int
			if fault == "denied" {
				pages, statuses = []string{`{"error":{"message":"fictional-sensitive-provider-detail"}}`}, []int{403}
			}
			if fault == "late denial" {
				pages[1] = `{"error":{"message":"fictional-sensitive-provider-detail"}}`
				statuses = []int{200, 403}
			}
			calls := servicePagesFixture(t, reader, pages, statuses)
			client := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
			ctx := context.Background()
			if fault == "canceled" {
				child, cancel := context.WithCancel(ctx)
				cancel()
				ctx = child
			}
			if fault == "canceled during read" {
				child, cancel := context.WithCancel(ctx)
				defer cancel()
				ctx = child
				base := reader.base
				reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
					response, err := base.RoundTrip(request)
					if request.URL.Host == "serviceusage.googleapis.com" {
						cancel()
					}
					return response, err
				})
			}
			if fault == "deadline" {
				child, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
				ctx = child
			}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			got, err := client.readAPIs(ctx, common, []string{"compute.googleapis.com"})
			if (err == nil) != (fault == "success") {
				t.Fatal("trace changed native read outcome", err)
			}
			wantCalls := 0
			switch fault {
			case "success":
				wantCalls = 2
				if len(got) != 1 {
					t.Fatal("service result changed")
				}
			case "late denial":
				wantCalls = 2
			case "denied", "canceled during read":
				wantCalls = 1
			}
			if *calls != wantCalls {
				t.Fatal("unexpected dispatch or retry", *calls)
			}
			records := readProviderTrace(t, path)
			if len(records) != 1 {
				t.Fatal("expected one logical record including all pages", len(records))
			}
			r := records[0]
			if r.Path != "google-client" || r.Mutation != "" || r.StartedAt.IsZero() || r.Milliseconds < 0 || len(r.Command) < 3 || strings.Join(r.Command[:3], " ") != "services list --enabled" {
				t.Fatal("native trace identity or timing missing", r)
			}
			expected := common
			expected.account = "<account>"
			if !slices.Equal(r.Command, globalArguments(expected, "services", "list", "--enabled", "--format=json(config.name,state)")) {
				t.Fatal("service forensic projection changed", r.Command)
			}
			expectedOutput := `[{"state":"ENABLED","config":{"name":"compute.googleapis.com"}}]`
			if fault == "success" {
				if r.ExitCode != 0 || r.Failure != "" || r.Stdout != "" || r.StdoutBytes != len(expectedOutput) || r.StdoutSHA256 != backupHash([]byte(expectedOutput)) {
					t.Fatal("service trace lost digest/length or exposed output", r)
				}
			} else if r.ExitCode == 0 || r.Failure == "" || r.Stdout != "" || r.StdoutBytes != 0 {
				t.Fatal("failure trace leaked output or reported success", r)
			}
			if strings.HasPrefix(fault, "canceled") && r.Failure != "canceled" || fault == "deadline" && r.Failure != "timeout" {
				t.Fatal("context failure classification changed", r.Failure)
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			for _, secret := range []string{"operator@example.com", "fictional-access", "fictional-sensitive-provider-detail", "Authorization", "compute.googleapis.com"} {
				if strings.Contains(string(raw), secret) {
					t.Fatal("native trace exposed sensitive data")
				}
			}
		})
	}
}

func TestGoogleServicesTraceWriteFailureDoesNotChangeRead(t *testing.T) {
	enableTestProviderTrace(t)
	providerTrace.mu.Lock()
	err := providerTrace.file.Close()
	providerTrace.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := servicePagesFixture(t, reader, []string{`{"services":[` + googleServiceItem("compute.googleapis.com") + `]}`}, nil)
	client := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := client.readAPIs(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, []string{"compute.googleapis.com"})
	if err != nil || len(got) != 1 || *calls != 1 {
		t.Fatal("trace write failure changed read or caused redispatch", err, *calls)
	}
}

func TestGoogleServicesTraceDoesNotInventCallsForReusedReads(t *testing.T) {
	path := enableTestProviderTrace(t)
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	page := `{"services":[` + googleServiceItem("compute.googleapis.com") + `]}`
	calls := servicePagesFixture(t, reader, []string{page, page}, nil)
	client := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	client.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	for _, ctx := range []context.Context{context.Background(), context.Background(), withFreshReads(context.Background())} {
		if _, err := client.readAPIs(ctx, common, []string{"compute.googleapis.com"}); err != nil {
			t.Fatal(err)
		}
	}
	if records := readProviderTrace(t, path); *calls != 2 || len(records) != 2 {
		t.Fatal("reuse or forced-fresh trace count changed", *calls, len(records))
	}
}
