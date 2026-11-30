// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func batchFixture(t *testing.T) (sdkIAMContextBatchTarget, []backupAccessProbe, []backupAccessSDKFixture) {
	t.Helper()
	one := testIAMContextTarget()
	two := one
	two.Probe.Permission = "compute.instances.list"
	target := sdkIAMContextBatchTarget{Account: one.Account, Project: one.Project, ProjectNumber: "123456789", Probes: []IAMProbe{one.Probe, two.Probe}}
	var probes []backupAccessProbe
	var rows []backupAccessSDKFixture
	for _, p := range target.Probes {
		single := sdkIAMContextTarget{Account: target.Account, Project: target.Project, ProjectNumber: target.ProjectNumber, Probe: p}
		probes = append(probes, backupAccessProbe{Probe: p, Expectation: backupAccessGranted})
		rows = append(rows, backupAccessSDKFixture{single, iamContextFixture(t, single, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_NOT_ENFORCED")})
	}
	return target, probes, rows
}
func TestIAMContextBatchRejectsIncompleteOrUnboundMatrix(t *testing.T) {
	target, probes, rows := batchFixture(t)
	a, b := rows[0].Response, rows[1].Response
	for _, bad := range []string{"null", "[]", "[" + a + "]", "[" + a + "," + b + "," + b + "]", "[" + b + "," + a + "]", "[" + a + "," + a + "]", "[" + a + "," + strings.ReplaceAll(b, "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO") + "]", "[" + a + "," + strings.ReplaceAll(b, "operator@example.invalid", "foreign@example.invalid") + "]", "[" + a + "," + b + "]{}", "[" + a + ",null]"} {
		got, err := parseIAMContextBatch([]byte(bad), target, probes)
		if err == nil || got != nil {
			t.Fatal("partial or unbound matrix accepted")
		}
	}
	got, err := parseIAMContextBatch([]byte("["+a+","+b+"]"), target, probes)
	if err != nil || len(got) != 2 {
		t.Fatal("complete matrix rejected", err)
	}
	target.Probes = []IAMProbe{target.Probes[0], target.Probes[0]}
	target.Probes[1].StepID = "different-step"
	if target.valid() {
		t.Fatal("duplicate effective tuple admitted")
	}
	target.Probes = nil
	if target.valid() {
		t.Fatal("empty target admitted")
	}
	for n := 0; n < 17; n++ {
		target.Probes = append(target.Probes, probes[0].Probe)
	}
	if target.valid() {
		t.Fatal("oversize target admitted")
	}
}

// The batch reader dispatches one ordered matrix under one identity bracket.
// Invalid input and a replaced runtime stop before the provider; a failed or
// hung row returns no partial evidence and none of the provider's text.
func TestIAMContextBatchReaderBoundary(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, fault := range []string{"none", "duplicate", "canceled", "failure", "replacement", "timeout", "oversize request", "unknown expectation"} {
		t.Run(fault, func(t *testing.T) {
			target, probes, _ := batchFixture(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid"), identityProjectFixture, 200)
			base := r.base
			calls, identities := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					if req.URL.Host == "cloudresourcemanager.googleapis.com" {
						identities++
					}
					return base.RoundTrip(req)
				}
				calls++
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if calls > len(target.Probes) || json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Permission != target.Probes[calls-1].Permission {
					t.Fatal("matrix replay or reorder")
				}
				if calls == 2 && fault == "failure" {
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"message":"SYNTHETIC_SECRET"}}`)), Request: req}, nil
				}
				if calls == 2 && fault == "timeout" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				single := sdkIAMContextTarget{Account: target.Account, Project: target.Project, ProjectNumber: target.ProjectNumber, Probe: target.Probes[calls-1]}
				raw := googleContextProvider(t, single, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_NOT_ENFORCED")
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c, runtime, _ := googleSnapshotClientFixture(t, r)
			reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, runtime: runtime, request: c.identitySnapshotRequest()}
			reader.request.Timeout = time.Second
			if fault == "replacement" {
				replacement := runtime.python + ".replacement"
				if os.WriteFile(replacement, []byte("#!/bin/sh\nexit 0\n"), 0700) != nil || os.Rename(replacement, runtime.python) != nil {
					t.Fatal("replacement fixture")
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "duplicate":
				probes[1] = probes[0]
			case "timeout":
				reader.request.Timeout = 250 * time.Millisecond
			case "oversize request":
				probes[0].Probe.StepID = strings.Repeat("x", 128<<10)
			case "unknown expectation":
				probes[0].Expectation = "unknown"
			}
			started := time.Now()
			got, err := reader.readDecisions(ctx, probes)
			if fault == "none" {
				if err != nil || len(got) != 2 || calls != 2 || identities != 1 {
					t.Fatal("matrix did not use one ordered identity bracket", err, calls, identities)
				}
			} else {
				if err == nil || got != nil {
					t.Fatal("failed matrix returned evidence")
				}
				if strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("provider output leaked")
				}
			}
			if (fault == "duplicate" || fault == "canceled" || fault == "replacement" || fault == "oversize request" || fault == "unknown expectation") && (calls != 0 || identities != 0) {
				t.Fatal("invalid request reached the provider")
			}
			if fault == "timeout" && time.Since(started) > 2*time.Second {
				t.Fatal("request timeout did not bound the matrix")
			}
		})
	}
}
