// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGoogleContextIAMBatchOrderedAtomicCredentials(t *testing.T) {
	for _, mode := range []string{"success", "later failure", "swapped tuple", "cancellation", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			fastGoogleContextQuota(t)
			one := googleContextTarget()
			two := one
			two.Probe.Permission = "storage.objects.delete"
			target := sdkIAMContextBatchTarget{Account: one.Account, Project: one.Project, ProjectNumber: one.ProjectNumber, Probes: []IAMProbe{one.Probe, two.Probe}}
			if mode == "duplicate" {
				target.Probes[1] = one.Probe
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls, identities := 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					if req.URL.Host == "cloudresourcemanager.googleapis.com" {
						identities++
					}
					return base.RoundTrip(req)
				}
				calls++
				want := one
				if calls == 2 {
					want = two
				}
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Permission != want.Probe.Permission || req.Header.Get("Authorization") != "Bearer fictional-access" {
					t.Fatal("ordered request or identity changed")
				}
				if calls == 1 {
					if err := os.WriteFile(r.filename, []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				status := 200
				if calls == 2 && mode == "later failure" {
					status = 403
				}
				if calls == 2 && mode == "swapped tuple" {
					want = one
				}
				if calls == 2 && mode == "cancellation" {
					cancel()
				}
				raw := googleContextProvider(t, want, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			raw, err := r.contextIAMBatch(ctx, target)
			if mode == "success" {
				expected := "[" + iamContextFixture(t, one, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED") + "," + iamContextFixture(t, two, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED") + "]"
				if err != nil || string(raw) != expected || calls != 2 || identities != 1 {
					t.Fatal("matrix or credential continuity changed", err, calls, identities)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("partial matrix escaped", err)
			}
			if mode == "duplicate" && (calls != 0 || identities != 0) {
				t.Fatal("invalid matrix dispatched")
			}
		})
	}
}

func TestGoogleContextIAMBatchSharedRetryBudget(t *testing.T) {
	fastGoogleContextQuota(t)
	one := googleContextTarget()
	target := sdkIAMContextBatchTarget{Account: one.Account, Project: one.Project, ProjectNumber: one.ProjectNumber}
	for _, permission := range []string{"storage.objects.get", "storage.objects.delete", "storage.objects.create"} {
		p := one.Probe
		p.Permission = permission
		target.Probes = append(target.Probes, p)
	}
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "policytroubleshooter.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if calls > 5 {
			t.Fatal("retry budget reset between rows")
		}
		row := (calls - 1) / 2
		want := one
		want.Probe = target.Probes[row]
		var input struct {
			Tuple googleContextIAMTuple `json:"accessTuple"`
		}
		if json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Permission != want.Probe.Permission {
			t.Fatal("matrix replay or reorder")
		}
		header := make(http.Header)
		status := 200
		raw := googleContextProvider(t, want, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		if calls%2 == 1 {
			status = 429
			raw = `{"error":{"code":429}}`
		}
		if calls == 5 {
			header.Set("Retry-After", "29")
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	started := time.Now()
	raw, err := r.contextIAMBatch(context.Background(), target)
	if err == nil || len(raw) != 0 || calls != 5 || time.Since(started) < 3*time.Second {
		t.Fatal("whole-matrix quota budget changed", err, calls)
	}
}

func TestGoogleContextIAMBatchCallerReuseAndValidation(t *testing.T) {
	fastGoogleContextQuota(t)
	one := googleContextTarget()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "policytroubleshooter.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		raw := googleContextProvider(t, one, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	reader := backupAccessReader{client: c, common: commandContext{account: one.Account, project: one.Project, projectNumber: one.ProjectNumber}, runtime: runtime, request: c.identitySnapshotRequest()}
	probes := []backupAccessProbe{{Probe: one.Probe, Expectation: backupAccessGranted}}
	for range 2 {
		if result, err := reader.readDecisions(context.Background(), probes); err != nil || len(result) != 1 {
			t.Fatal("caller failed", err)
		}
	}
	if calls != 1 {
		t.Fatal("matrix reuse lost")
	}
	if _, err := reader.readDecisions(withFreshReads(context.Background()), probes); err != nil {
		t.Fatal(err)
	}
	noteProviderMutation("storage")
	if _, err := reader.readDecisions(context.Background(), probes); err != nil || calls != 3 {
		t.Fatal("matrix invalidation lost", err)
	}
	probes[0].Expectation = backupAccessDenied
	if result, err := reader.readDecisions(context.Background(), probes); err == nil || len(result) != 0 {
		t.Fatal("grant accepted as deny")
	}
	probes[0].Expectation = "invalid"
	if _, err := reader.readDecisions(context.Background(), probes); err == nil || calls != 3 {
		t.Fatal("invalid expectation dispatched")
	}
	probes[0].Expectation = backupAccessGranted
	reader.request.StdoutLimitBytes = 1
	if result, err := reader.readDecisions(withFreshReads(context.Background()), probes); err == nil || len(result) != 0 {
		t.Fatal("output limit ignored")
	}
	if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "sdk-identity") {
		t.Fatal("legacy fallback")
	}
}

func TestGoogleContextIAMBatchAggregateBounds(t *testing.T) {
	fastGoogleContextQuota(t)
	one := googleContextTarget()
	target := sdkIAMContextBatchTarget{Account: one.Account, Project: one.Project, ProjectNumber: one.ProjectNumber}
	// Find a valid matrix whose canonical response, including decision fields,
	// exceeds the aggregate cap even though the input fits and each row fits.
	found := false
	for width := 3600; width < 4100; width++ {
		target.Probes = nil
		rows := []string{}
		for n := range 16 {
			p := one.Probe
			p.ResourceName = "projects/" + one.Project + "/objects/" + fmt.Sprint(n) + strings.Repeat("x", width)
			p.FullResourceName = "//" + p.ResourceService + "/" + p.ResourceName
			target.Probes = append(target.Probes, p)
			single := one
			single.Probe = p
			rows = append(rows, iamContextFixture(t, single, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"))
		}
		encoded, err := json.Marshal(target)
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) <= 128<<10 && len(strings.Join(rows, ","))+2 > 128<<10 {
			found = true
			break
		}
	}
	if !found || !target.valid() {
		t.Fatal("invalid aggregate boundary fixture")
	}
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "policytroubleshooter.googleapis.com" {
			return base.RoundTrip(req)
		}
		if calls >= len(target.Probes) {
			t.Fatal("unexpected replay")
		}
		single := one
		single.Probe = target.Probes[calls]
		calls++
		raw := googleContextProvider(t, single, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	if raw, err := r.contextIAMBatch(context.Background(), target); err == nil || len(raw) != 0 || calls == 0 {
		t.Fatal("oversized aggregate escaped", err, calls)
	}
	before := calls
	target.Probes[0].StepID = strings.Repeat("x", 128<<10)
	if raw, err := r.contextIAMBatch(context.Background(), target); err == nil || len(raw) != 0 || calls != before {
		t.Fatal("oversized target dispatched")
	}
}
