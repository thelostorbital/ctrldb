// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type teardownResourceDeleteCase struct {
	target                    teardownTarget
	host, method, path, query string
	escapedPath, body, reply  string
	status                    int
	journal                   string
}

const teardownProjectBindingFixture = `{"etag":"BwYAAAAAAAA=","version":3,"bindings":[{"role":"roles/viewer","members":["user:operator@example.com"]}]}`

// Expected requests are written out by hand from the pinned SDK program, not
// derived from the production request table.
func teardownResourceDeleteCases() []teardownResourceDeleteCase {
	base := teardownTarget{Account: "operator@example.com", Project: "example-project"}
	with := func(kind, name string, edit func(*teardownTarget)) teardownTarget {
		t := base
		t.Kind, t.Name = kind, name
		if edit != nil {
			edit(&t)
		}
		return t
	}
	const plain = "alt=json&prettyPrint=false"
	return []teardownResourceDeleteCase{
		{target: with("secret", "projects/example-project/secrets/fixture-secret", func(t *teardownTarget) { t.Etag = `"1700000000000000"` }),
			host: "secretmanager.googleapis.com", method: "DELETE", path: "/v1/projects/example-project/secrets/fixture-secret", query: "alt=json&etag=%221700000000000000%22&prettyPrint=false", reply: "{}", status: 200, journal: "{}\n"},
		{target: with("service-account", "123456789012345678901", nil),
			host: "iam.googleapis.com", method: "DELETE", path: "/v1/projects/-/serviceAccounts/123456789012345678901", query: plain, reply: "{}", status: 200, journal: "{}\n"},
		{target: with("iam-role", "projects/example-project/roles/ctrldbFixture", func(t *teardownTarget) { t.Etag = "BwYAAAAAAAA=" }),
			host: "iam.googleapis.com", method: "DELETE", path: "/v1/projects/example-project/roles/ctrldbFixture", query: "alt=json&etag=BwYAAAAAAAA%3D&prettyPrint=false", reply: `{"name":"projects/example-project/roles/ctrldbFixture","etag":"BwYAAAAAAAE=","deleted":true}`, status: 200},
		{target: with("bucket", "ctrldb-fixture-bucket", func(t *teardownTarget) { t.Metageneration = "7" }),
			host: "storage.googleapis.com", method: "DELETE", path: "/storage/v1/b/ctrldb-fixture-bucket", query: "alt=json&ifMetagenerationMatch=7&prettyPrint=false", status: 204, journal: "{}\n"},
		{target: with("object", "backups/2026/base.tar", func(t *teardownTarget) { t.Bucket, t.Generation = "ctrldb-fixture-bucket", "1700000000000001" }),
			host: "storage.googleapis.com", method: "DELETE", path: "/storage/v1/b/ctrldb-fixture-bucket/o/backups/2026/base.tar", escapedPath: "/storage/v1/b/ctrldb-fixture-bucket/o/backups%2F2026%2Fbase.tar", query: "alt=json&generation=1700000000000001&ifGenerationMatch=1700000000000001&prettyPrint=false", status: 204, journal: "{}\n"},
		{target: with("alert-channel", "projects/example-project/notificationChannels/123", nil),
			host: "monitoring.googleapis.com", method: "DELETE", path: "/v3/projects/example-project/notificationChannels/123", query: plain, reply: "{}", status: 200, journal: "{}\n"},
		{target: with("alert-policy", "projects/example-project/alertPolicies/456", nil),
			host: "monitoring.googleapis.com", method: "DELETE", path: "/v3/projects/example-project/alertPolicies/456", query: plain, reply: "{}", status: 200, journal: "{}\n"},
		{target: with("metric-descriptor", "projects/example-project/metricDescriptors/custom.googleapis.com/ctrldb/health", nil),
			host: "monitoring.googleapis.com", method: "DELETE", path: "/v3/projects/example-project/metricDescriptors/custom.googleapis.com/ctrldb/health", query: plain, reply: "{}", status: 200, journal: "{}\n"},
		{target: with("transfer-job", "transferJobs/ctrldb-fixture-1", nil),
			host: "storagetransfer.googleapis.com", method: "PATCH", path: "/v1/transferJobs/ctrldb-fixture-1", query: plain, body: `{"projectId":"example-project","transferJob":{"status":"DELETED"},"updateTransferJobFieldMask":"status"}`, reply: `{"name":"transferJobs/ctrldb-fixture-1","projectId":"example-project","status":"DELETED"}`, status: 200},
		{target: with("project-binding", "example-project", func(t *teardownTarget) { t.Body = json.RawMessage(teardownProjectBindingFixture) }),
			host: "cloudresourcemanager.googleapis.com", method: "POST", path: "/v1/projects/example-project:setIamPolicy", query: plain, body: `{"policy":` + teardownProjectBindingFixture + `,"updateMask":"bindings,etag"}`, reply: `{"version":3,"etag":"BwYAAAAAAAE=","bindings":[]}`, status: 200},
	}
}

func teardownResourceDeleteReader(t *testing.T, tc teardownResourceDeleteCase, status int, reply string) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		// Every case is a mutation; reads (including the identity check on the
		// resource manager host) belong to the identity fixture.
		if req.URL.Host != tc.host || req.Method == http.MethodGet {
			return base.RoundTrip(req)
		}
		*calls++
		escaped := tc.escapedPath
		if escaped == "" {
			escaped = tc.path
		}
		deadline, ok := req.Context().Deadline()
		if !ok || time.Until(deadline) > 20*time.Second || req.Method != tc.method || req.URL.Path != tc.path || req.URL.EscapedPath() != escaped || req.URL.RawQuery != tc.query || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound mutation request", req.Method, req.URL.String())
		}
		var sent []byte
		if req.Body != nil {
			sent, _ = io.ReadAll(req.Body)
		}
		if (tc.body == "") != (len(sent) == 0) || (tc.body != "" && !sameTeardownRequestJSON(sent, []byte(tc.body))) {
			t.Fatal("mutation body changed", string(sent))
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(reply)), Request: req}, nil
	})
	return r, calls
}

func TestGoogleTeardownResourceDeleteEveryKind(t *testing.T) {
	cases := teardownResourceDeleteCases()
	if len(cases) != len(googleTeardownResourceEndpoints) {
		t.Fatal("a non-Compute teardown kind has no reviewed request")
	}
	for _, tc := range cases {
		t.Run(tc.target.Kind, func(t *testing.T) {
			r, calls := teardownResourceDeleteReader(t, tc, tc.status, tc.reply)
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			version := mutationVersion([]string{"storage"})
			got, err := c.deleteTeardownResource(context.Background(), runtime, tc.target)
			want := tc.journal
			if want == "" {
				normalized, nerr := teardownDeleteSDKJSON([]byte(tc.reply))
				if nerr != nil {
					t.Fatal(nerr)
				}
				want = string(normalized)
			}
			if err != nil || string(got) != want || *calls != 1 || len(commandLog(t, sdk)) != before || mutationVersion([]string{"storage"}) != version+1 {
				t.Fatal("mutation, journal response, fallback or invalidation changed", err, string(got), *calls)
			}
		})
	}
}

func TestGoogleTeardownResourceDeleteFailureIsUnknown(t *testing.T) {
	for _, tc := range teardownResourceDeleteCases() {
		for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 412, 429, 500, 503} {
			if status == tc.status {
				continue
			}
			r, calls := teardownResourceDeleteReader(t, tc, status, `{"error":"SYNTHETIC_SECRET"}`)
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			got, err := c.deleteTeardownResource(context.Background(), runtime, tc.target)
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || *calls != 1 || len(commandLog(t, sdk)) != before {
				t.Fatal("failure accepted, retried, leaked or fell back", tc.target.Kind, status, err, *calls)
			}
		}
	}
}

func TestGoogleTeardownResourceDeleteRefusesBeforeDispatch(t *testing.T) {
	cases := teardownResourceDeleteCases()
	byKind := map[string]teardownResourceDeleteCase{}
	for _, tc := range cases {
		byKind[tc.target.Kind] = tc
	}
	for name, edit := range map[string]func(*teardownResourceDeleteCase){
		"foreign numeric project": func(tc *teardownResourceDeleteCase) {
			*tc = byKind["secret"]
			tc.target.Name = "projects/999999999999/secrets/fixture-secret"
		},
		"foreign alert project": func(tc *teardownResourceDeleteCase) {
			*tc = byKind["alert-policy"]
			tc.target.Name = "projects/999999999999/alertPolicies/456"
		},
		"malformed role etag": func(tc *teardownResourceDeleteCase) {
			*tc = byKind["iam-role"]
			tc.target.Etag = "not+url/safe="
		},
		"foreign role project": func(tc *teardownResourceDeleteCase) {
			*tc = byKind["iam-role"]
			tc.target.Name = "projects/other-project/roles/ctrldbFixture"
		},
		"missing generation": func(tc *teardownResourceDeleteCase) {
			*tc = byKind["object"]
			tc.target.Generation = ""
		},
		"control character object": func(tc *teardownResourceDeleteCase) {
			*tc = byKind["object"]
			tc.target.Name = "backups/\x01base.tar"
		},
		"named service account": func(tc *teardownResourceDeleteCase) {
			*tc = byKind["service-account"]
			tc.target.Name = "writer@example-project.iam.gserviceaccount.com"
		},
		"incomplete project policy": func(tc *teardownResourceDeleteCase) {
			*tc = byKind["project-binding"]
			tc.target.Body = json.RawMessage(`{"etag":"BwYAAAAAAAA=","version":1,"bindings":[]}`)
		},
		"canceled": func(tc *teardownResourceDeleteCase) { *tc = byKind["bucket"] },
	} {
		t.Run(name, func(t *testing.T) {
			var tc teardownResourceDeleteCase
			edit(&tc)
			r, calls := teardownResourceDeleteReader(t, tc, tc.status, tc.reply)
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if name == "canceled" {
				cancel()
			}
			got, err := c.deleteTeardownResource(ctx, runtime, tc.target)
			if err == nil || len(got) != 0 || *calls != 0 || len(commandLog(t, sdk)) != before {
				t.Fatal("unsafe target dispatched or fell back", *calls, err)
			}
		})
	}
}

// The transport refuses a request that differs from the reviewed one in any
// way, and never sends a second request.
func TestGoogleTeardownResourceDeleteRejectsUnboundRequests(t *testing.T) {
	var transfer teardownResourceDeleteCase
	for _, tc := range teardownResourceDeleteCases() {
		if tc.target.Kind == "transfer-job" {
			transfer = tc
		}
	}
	for _, mode := range []string{"method", "host", "path", "query", "body field", "body value", "missing body", "if-match", "override", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			expected, ok := googleTeardownResourceRequestFor(transfer.target)
			if !ok {
				t.Fatal("fixture target refused")
			}
			calls := 0
			tr := &googleTeardownResourceDeleteHTTP{target: transfer.target, expected: expected, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(transfer.reply)), Request: req}, nil
			})}
			body := transfer.body
			switch mode {
			case "body field":
				body = strings.Replace(body, `}`, `,"latestOperationName":"x"}`, 1)
			case "body value":
				body = strings.Replace(body, "DELETED", "DISABLED", 1)
			case "missing body":
				body = ""
			}
			req, err := http.NewRequest(transfer.method, "https://"+transfer.host+transfer.path+"?"+transfer.query, bytes.NewReader([]byte(body)))
			if err != nil {
				t.Fatal(err)
			}
			if body == "" {
				req.Body = http.NoBody
			}
			switch mode {
			case "method":
				req.Method = "POST"
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path += "2"
			case "query":
				req.URL.RawQuery += "&updateMask=status"
			case "if-match":
				req.Header.Set("If-Match", "etag")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "repeat":
				res, e := tr.RoundTrip(req)
				if e != nil {
					t.Fatal(e)
				}
				_ = res.Body.Close()
				req, _ = http.NewRequest(transfer.method, "https://"+transfer.host+transfer.path+"?"+transfer.query, strings.NewReader(transfer.body))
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
