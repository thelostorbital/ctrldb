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

func TestGoogleMachineTypesTracePreservesLogicalCallsAndPrivacy(t *testing.T) {
	for _, fault := range []string{"success", "denied", "late denial", "canceled", "canceled during read", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			path := enableTestProviderTrace(t)
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			pages := []string{`{"items":[` + googleMachineItem("e2-standard-2") + `],"nextPageToken":"next"}`, `{"items":[]}`}
			var statuses []int
			if fault == "denied" {
				pages, statuses = []string{`{"error":{"message":"fictional-sensitive-provider-detail"}}`}, []int{403}
			}
			if fault == "late denial" {
				pages[1] = `{"error":{"message":"fictional-sensitive-provider-detail"}}`
				statuses = []int{200, 403}
			}
			calls := machinePagesFixture(t, reader, pages, statuses)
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
					if request.URL.Host == "compute.googleapis.com" {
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
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
			got, err := client.readMachineTypes(ctx, common)
			if (err == nil) != (fault == "success") {
				t.Fatal("trace changed native read outcome", err)
			}
			wantCalls := 0
			switch fault {
			case "success":
				wantCalls = 2
				if len(got) != 1 {
					t.Fatal("machine type result changed")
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
			if r.Path != "google-client" || r.Mutation != "" || r.StartedAt.IsZero() || r.Milliseconds < 0 || len(r.Command) < 3 || strings.Join(r.Command[:3], " ") != "compute machine-types list" {
				t.Fatal("native trace identity or timing missing", r)
			}
			expected := common
			expected.account = "<account>"
			if !slices.Equal(r.Command, globalArguments(expected, "compute", "machine-types", "list", "--zones="+expected.zone, "--format=json(name,zone,guestCpus,memoryMb,isSharedCpu,deprecated.state,selfLink)")) {
				t.Fatal("machine type forensic projection changed", r.Command)
			}
			if fault == "success" {
				if r.ExitCode != 0 || r.Failure != "" || r.Stdout == "" || r.StdoutBytes != len(r.Stdout) || r.StdoutSHA256 != backupHash([]byte(r.Stdout)) {
					t.Fatal("successful canonical compute output not retained", r)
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
			for _, secret := range []string{"operator@example.com", "fictional-access", "fictional-sensitive-provider-detail", "Authorization"} {
				if strings.Contains(string(raw), secret) {
					t.Fatal("native trace exposed sensitive data")
				}
			}
		})
	}
}

func TestGoogleMachineTypesTraceWriteFailureDoesNotChangeRead(t *testing.T) {
	enableTestProviderTrace(t)
	providerTrace.mu.Lock()
	err := providerTrace.file.Close()
	providerTrace.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := machinePagesFixture(t, reader, []string{`{"items":[` + googleMachineItem("e2-standard-2") + `]}`}, nil)
	client := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := client.readMachineTypes(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"})
	if err != nil || len(got) != 1 || *calls != 1 {
		t.Fatal("trace write failure changed read or caused redispatch", err, *calls)
	}
}

func TestGoogleMachineTypesTraceDoesNotInventCallsForReusedReads(t *testing.T) {
	path := enableTestProviderTrace(t)
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	page := `{"items":[` + googleMachineItem("e2-standard-2") + `]}`
	calls := machinePagesFixture(t, reader, []string{page, page}, nil)
	client := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	client.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
	for _, ctx := range []context.Context{context.Background(), context.Background(), withFreshReads(context.Background())} {
		if _, err := client.readMachineTypes(ctx, common); err != nil {
			t.Fatal(err)
		}
	}
	if records := readProviderTrace(t, path); *calls != 2 || len(records) != 2 {
		t.Fatal("reuse or forced-fresh trace count changed", *calls, len(records))
	}
}
