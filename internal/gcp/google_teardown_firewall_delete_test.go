// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const teardownFirewallDeleteFixture = `{"name":"operation-fixture","targetId":"9007199254740995","status":"PENDING","future":{"z":1,"a":"雪<>&"}}`

func teardownFirewallDeleteTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "compute-firewall", Name: "9007199254740995", RequestID: "11111111-1111-4111-8111-111111111111"}
}

func teardownFirewallDeleteFixtureReader(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		target := teardownFirewallDeleteTarget()
		deadline, ok := req.Context().Deadline()
		if !ok || time.Until(deadline) > 20*time.Second || req.Method != "DELETE" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/global/firewalls/"+target.Name || req.URL.RawQuery != "requestId="+target.RequestID || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || (req.Body != nil && req.Body != http.NoBody) {
			t.Fatal("unbound mutation request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownFirewallDeleteSingleDispatchAndInvalidation(t *testing.T) {
	r, calls := teardownFirewallDeleteFixtureReader(t, teardownFirewallDeleteFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	version := mutationVersion([]string{"storage", "iam"})
	got, err := c.deleteTeardownResource(context.Background(), runtime, teardownFirewallDeleteTarget())
	want, _ := googleTeardownDeleteOperationJSON([]byte(teardownFirewallDeleteFixture))
	if err != nil || string(got) != string(want) || *calls != 1 || len(commandLog(t, sdk)) != before || mutationVersion([]string{"storage", "iam"}) != version+1 {
		t.Fatal("mutation, journal response or cache invalidation changed", err)
	}
	if len(c.identities.entries) != 0 {
		t.Fatal("mutation reused identity cache")
	}
}

func TestGoogleTeardownFirewallDeleteSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_delete_operation_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input        json.RawMessage
		SDKJSON      string
		Rejected     string
		StrictReject bool
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 2650 {
		t.Fatal("missing SDK fixtures")
	}
	for i, tc := range cases {
		r, calls := teardownFirewallDeleteFixtureReader(t, string(tc.Input), 200)
		got, err := r.deleteTeardownCompute(context.Background(), teardownFirewallDeleteTarget())
		if tc.Rejected != "" || tc.StrictReject {
			if err == nil || len(got) != 0 {
				t.Fatalf("case%d accepted malformed response", i)
			}
		} else if err != nil || string(got) != tc.SDKJSON+"\n" {
			t.Fatalf("case%d journal response changed: %v", i, err)
		}
		if *calls != 1 {
			t.Fatal("mutation retried", i, *calls)
		}
	}
}

func TestGoogleTeardownFirewallDeleteFailureIsUnknown(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 412, 429, 500, 503} {
		r, calls := teardownFirewallDeleteFixtureReader(t, `{"error":"SYNTHETIC_SECRET"}`, status)
		c, runtime, sdk := googleSnapshotClientFixture(t, r)
		before := len(commandLog(t, sdk))
		version := mutationVersion([]string{"network"})
		got, err := c.deleteTeardownResource(context.Background(), runtime, teardownFirewallDeleteTarget())
		if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || *calls != 1 || len(commandLog(t, sdk)) != before || mutationVersion([]string{"network"}) != version+1 {
			t.Fatal("failure retried, hidden, leaked or fell back", status, err)
		}
	}
}

type teardownDeleteCaptureBody struct {
	io.Reader
	closed   *bool
	cancel   context.CancelFunc
	closeErr error
}

func (b teardownDeleteCaptureBody) Close() error {
	*b.closed = true
	if b.cancel != nil {
		b.cancel()
	}
	return b.closeErr
}

func TestGoogleTeardownFirewallDeleteInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "lost", "body", "close", "cancel-after-response", "runtime", "selector", "request-id", "foreign-account"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if mode == "lost" {
					return nil, errors.New("SYNTHETIC_SECRET")
				}
				res := inheritedRoleHTTPResponse(req, teardownFirewallDeleteFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				if mode == "close" {
					res.Body = teardownDeleteCaptureBody{Reader: strings.NewReader(teardownFirewallDeleteFixture), closed: &closed, closeErr: io.ErrUnexpectedEOF}
				}
				if mode == "cancel-after-response" {
					res.Body = teardownDeleteCaptureBody{Reader: strings.NewReader(teardownFirewallDeleteFixture), closed: &closed, cancel: cancel}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownFirewallDeleteTarget()
			switch mode {
			case "canceled":
				cancel()
			case "runtime":
				runtime.root += "-foreign"
			case "selector":
				target.Name = "named-rule"
			case "request-id":
				target.RequestID = "00000000-0000-0000-0000-000000000000"
			case "foreign-account":
				target.Account = "foreign@example.com"
			}
			if mode == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			got, err := c.deleteTeardownResource(ctx, runtime, target)
			if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || len(commandLog(t, sdk)) != before {
				t.Fatal("failure accepted or fallback", err)
			}
			want := 0
			switch mode {
			case "deadline", "lost", "body", "close", "cancel-after-response":
				want = 1
			}
			if calls != want {
				t.Fatal("unexpected mutation count", calls, want)
			}
			if mode == "close" || mode == "cancel-after-response" {
				expected, _ := googleTeardownDeleteOperationJSON([]byte(teardownFirewallDeleteFixture))
				if string(got) != string(expected) || !closed {
					t.Fatal("complete uncertain response lost")
				}
			} else if len(got) != 0 {
				t.Fatal("unexpected response")
			}
			if mode == "body" && !closed {
				t.Fatal("body leaked")
			}
		})
	}
}

func TestGoogleTeardownFirewallDeleteRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "selector", "request-id", "query", "body", "range", "override", "fragment", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			target := teardownFirewallDeleteTarget()
			calls := 0
			expected, _ := googleTeardownComputeRequestFor(target)
			tr := &googleTeardownComputeDeleteHTTP{target: target, expected: expected, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownFirewallDeleteFixture, 200), nil
			})}
			req, err := http.NewRequest("DELETE", "https://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls/"+target.Name+"?requestId="+target.RequestID, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "method":
				req.Method = "POST"
			case "host":
				req.URL.Host = "foreign.example"
			case "selector":
				req.URL.Path += "1"
			case "request-id":
				req.URL.RawQuery = "requestId=22222222-2222-4222-8222-222222222222"
			case "query":
				req.URL.RawQuery += "&requestId=" + target.RequestID
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "GET")
			case "fragment":
				req.URL.Fragment = "foreign"
			case "repeat":
				res, e := tr.RoundTrip(req)
				if e != nil {
					t.Fatal(e)
				}
				_ = res.Body.Close()
			}
			res, err := tr.RoundTrip(req)
			want := 0
			if mode == "repeat" {
				want = 1
			}
			if err == nil || res != nil || calls != want {
				t.Fatal("unbound or repeated mutation", calls)
			}
		})
	}
}
