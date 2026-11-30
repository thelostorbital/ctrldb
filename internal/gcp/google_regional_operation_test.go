// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGoogleOriginalSubnetOperationPolling(t *testing.T) {
	for _, fault := range []string{"none", "region", "operation id", "operation name", "target id", "insert time", "unknown", "duplicate", "malformed", "provider error", "first denied", "denied", "absent", "quota", "unavailable", "oversized", "cancel", "expiry", "tampered name"} {
		t.Run(fault, func(t *testing.T) {
			target, initial, dispatched, received := subnetSubmissionFixture(t, "RUNNING")
			_, done, _, _ := subnetSubmissionFixture(t, "DONE")
			submission, err := parseSubnetSubmission(initial, target, dispatched, received)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "tampered name" {
				submission.operationName = "operation-foreign"
			}
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			r, identities := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			base, calls := r.base, 0
			at := received.Add(time.Second)
			until := at.Add(30 * time.Second)
			c.clock = func() time.Time { return at }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/operations/operation-example" || req.URL.Query().Get("fields") != googleRegionalOperationFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("wrong original operation request")
				}
				raw, status := string(initial), 200
				if calls == 1 && fault == "first denied" {
					status = 403
				}
				if calls == 2 {
					raw = string(done)
					switch fault {
					case "region":
						raw = strings.ReplaceAll(raw, "us-central1", "us-east1")
					case "operation id":
						raw = strings.Replace(raw, `"id":"3001"`, `"id":"3002"`, 1)
					case "operation name":
						raw = strings.ReplaceAll(raw, "operation-example", "operation-foreign")
					case "target id":
						raw = strings.Replace(raw, `"targetId":"2001"`, `"targetId":"2002"`, 1)
					case "insert time":
						var w map[string]any
						_ = json.Unmarshal(done, &w)
						w["insertTime"] = dispatched.Add(1500 * time.Millisecond)
						b, _ := json.Marshal(w)
						raw = string(b)
					case "unknown":
						raw = `{"unknown":true,` + raw[1:]
					case "duplicate":
						raw = `{"id":"3001",` + raw[1:]
					case "malformed":
						raw = `{`
					case "provider error":
						raw = `{"error":{"errors":[{"message":"SYNTHETIC_SECRET_VALUE"}]},` + raw[1:]
					case "denied":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					case "oversized":
						raw = strings.Repeat("x", int(readStdoutLimit)+1)
					case "cancel":
						cancel()
					case "expiry":
						at = until
					}
				}
				if status != 200 {
					raw = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`
				}
				if fault == "none" && calls == 2 {
					raw = strings.Replace(raw, `"status":"DONE",`, "", 1)
					raw = `{"status":"DONE",` + raw[1:]
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			raw, err := c.waitOriginalSubnetOperation(ctx, submission, "123456789", until, time.Millisecond)
			if fault == "none" {
				var expected bytes.Buffer
				if json.Indent(&expected, done, "", "  ") != nil {
					t.Fatal("fixture encoding")
				}
				expected.WriteByte('\n')
				if err != nil || !bytes.Equal(raw, expected.Bytes()) {
					t.Fatal("legacy completed-operation bytes changed", err)
				}
			} else if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("unsafe completed operation", err)
			}
			want := 2
			if fault == "first denied" {
				want = 1
			}
			if fault == "tampered name" {
				want = 0
			}
			if calls != want {
				t.Fatal("reused, retried or rediscovered operation", calls)
			}
			if want == 0 && (*identities != [3]int{} || len(commandLog(t, sdk)) != 0) {
				t.Fatal("tampered operation reached provider")
			}
			if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "compute operations") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleOriginalSubnetOperationLegacyFreshness(t *testing.T) {
	target, initial, dispatched, received := subnetSubmissionFixture(t, "RUNNING")
	_, done, _, _ := subnetSubmissionFixture(t, "DONE")
	submission, err := parseSubnetSubmission(initial, target, dispatched, received)
	if err != nil {
		t.Fatal(err)
	}
	c, sdk, _ := bootImageTestClient(t)
	c.clock = func() time.Time { return received.Add(time.Second) }
	c.reuseIdentities()
	scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", string(initial), string(done))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := c.waitOriginalSubnetOperation(ctx, submission, "123456789", received.Add(30*time.Second), time.Millisecond)
	if err != nil || !bytes.Equal(got, done) || strings.Count(strings.Join(commandLog(t, sdk), "\n"), "compute operations describe operation-example") != 2 {
		t.Fatal("operation polling reused running state", err, bytes.Equal(got, done), string(got), string(done), commandLog(t, sdk))
	}
}

func TestGoogleRegionalOperationAdmissionAndDeadline(t *testing.T) {
	for _, fault := range []string{"deadline", "canceled", "identity", "project number", "name", "region", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", region: "us-central1"}
			name := "operation-example"
			switch fault {
			case "project number":
				common.projectNumber = "987654321"
			case "region":
				common.region = "../foreign"
			case "name":
				name = "../foreign"
			case "timeout":
				c.commandTimeout = readTimeout + time.Second
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readRegionalOperation(ctx, common, name)
			want := 0
			if fault == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("unsafe or retried operation read", err, calls)
			}
		})
	}
}

func TestGoogleRegionalOperationTransportRejectsBroaderAccess(t *testing.T) {
	target := googleRegionalOperationTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "operation-example", "us-central1"}
	for _, fault := range []string{"method", "host", "path", "wait", "query", "conditional", "body"} {
		t.Run(fault, func(t *testing.T) {
			called := false
			tr := &googleRegionalOperationHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil })}
			req, _ := http.NewRequest(http.MethodGet, "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "method":
				req.Method = http.MethodDelete
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path += "-other"
			case "wait":
				req.URL.Path += "/wait"
			case "query":
				req.URL.RawQuery = "fields=*"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("x"))
			}
			if _, err := tr.RoundTrip(req); err == nil || called {
				t.Fatal("broader operation request dispatched")
			}
		})
	}
}

func TestGoogleRegionalOperationInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized target not configured")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER"), region: os.Getenv("CTRLDB_TEST_GOOGLE_REGION")}
	name, id, targetID := os.Getenv("CTRLDB_TEST_GOOGLE_OPERATION"), os.Getenv("CTRLDB_TEST_GOOGLE_OPERATION_ID"), os.Getenv("CTRLDB_TEST_GOOGLE_OPERATION_TARGET_ID")
	if name == "" || !validNetworkID(id) || !validNetworkID(targetID) {
		t.Fatal("original recorded operation identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := &ReadClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: 30 * time.Second}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		raw, err := c.readRegionalOperation(ctx, common, name)
		if err != nil {
			t.Fatal("live original operation read failed")
		}
		var w subnetSubmissionWire
		if decodeNetworkProviderJSON(raw, &w) != nil || w.ID != id || !computeSelfLinkMatches(w.Region, "projects/"+common.project+"/regions/"+common.region) || w.Name != name || w.TargetID != targetID || w.Status != "DONE" || len(w.Error) != 0 || w.HTTPErrorStatusCode != 0 || w.HTTPErrorMessage != "" {
			t.Fatal("live operation identity/status mismatch")
		}
		if pass > 0 && !bytes.Equal(raw, previous) {
			t.Fatal("completed operation changed")
		}
		previous = raw
	}
	t.Log("two fresh original regional operation reads matched recorded numeric operation and target identities; no resource mutation")
}
