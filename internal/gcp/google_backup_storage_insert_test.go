// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// backupStorageInsertFixture is an identity reader whose provider writes are
// recorded and answered from replies in order; identity reads go to the
// identity fixture.
func backupStorageInsertFixture(t *testing.T, replies []drReply) (*googleIdentityReader, *[]*http.Request, *[]string) {
	t.Helper()
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, requests, bodies, pending := reader.base, []*http.Request{}, []string{}, append([]drReply(nil), replies...)
	reader.base = identityRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" || r.URL.Host == "www.googleapis.com" || r.URL.Host == "cloudresourcemanager.googleapis.com" && strings.HasPrefix(r.URL.Path, "/v1/projects/") {
			return base.RoundTrip(r)
		}
		if len(pending) == 0 || r.Header.Get("X-Goog-User-Project") != "example-project" || r.Header.Get("Authorization") != "Bearer fictional-access" {
			t.Fatal("unexpected backup storage request", r.Method, r.URL)
		}
		body := ""
		if r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			body = string(raw)
		}
		requests, bodies = append(requests, r), append(bodies, body)
		reply := pending[0]
		pending = pending[1:]
		return &http.Response{StatusCode: reply.status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(reply.body)), Request: r}, nil
	})
	return reader, &requests, &bodies
}

func backupStorageInsertTarget(kind string, body string) sdkBackupStorageTarget {
	t := sdkBackupStorageTarget{Account: "operator@example.com", Project: "example-project", Kind: kind, RequestID: "00000000-0000-4000-8000-000000000000", Body: json.RawMessage(body)}
	switch kind {
	case "backup-tag-binding", "dr-backup-tag-binding":
		t.Location = "US-CENTRAL1"
	case "backup-iam", "dr-backup-iam":
		t.Bucket = "example-backups"
	case "backup-deny", "dr-backup-deny":
		t.Parent, t.PolicyID = "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies", "ctrldb-staging-backup-home"
	}
	return t
}

func sameJSON(t *testing.T, got, want string) bool {
	t.Helper()
	var g, w any
	if json.Unmarshal([]byte(got), &g) != nil || json.Unmarshal([]byte(want), &w) != nil {
		return false
	}
	return reflect.DeepEqual(g, w)
}

// TestGoogleBackupStorageInsertDispatchesEachKindOnce checks every protected
// backup storage write at the official-client boundary: one request with the
// exact method, host, escaped path and query the legacy program used, the
// reviewed body sent unchanged (false and empty values included), the
// selected project billed, and the provider's raw answer returned.
func TestGoogleBackupStorageInsertDispatchesEachKindOnce(t *testing.T) {
	cases := []struct {
		kind, body, method, host, path string
		query                          map[string]string
	}{
		{"backup-tag-key", `{"parent":"projects/123456789","shortName":"ctrldb-backup","description":"CtrlDB backup class"}`,
			http.MethodPost, "cloudresourcemanager.googleapis.com", "/v3/tagKeys", nil},
		{"backup-tag-home", `{"parent":"tagKeys/111","shortName":"permanent-home"}`,
			http.MethodPost, "cloudresourcemanager.googleapis.com", "/v3/tagValues", nil},
		{"backup-tag-dr", `{"parent":"tagKeys/111","shortName":"permanent-dr"}`,
			http.MethodPost, "cloudresourcemanager.googleapis.com", "/v3/tagValues", nil},
		{"backup-tag-binding", `{"parent":"//storage.googleapis.com/projects/_/buckets/example-backups","tagValue":"tagValues/222"}`,
			http.MethodPost, "us-central1-cloudresourcemanager.googleapis.com", "/v3/tagBindings", nil},
		{"dr-backup-tag-binding", `{"parent":"//storage.googleapis.com/projects/_/buckets/example-dr","tagValue":"tagValues/333"}`,
			http.MethodPost, "us-central1-cloudresourcemanager.googleapis.com", "/v3/tagBindings", nil},
		{"backup", `{"name":"example-backups","location":"US-CENTRAL1","versioning":{"enabled":false},"labels":{}}`,
			http.MethodPost, "storage.googleapis.com", "/storage/v1/b", map[string]string{"project": "example-project", "enableObjectRetention": "false", "fields": backupBucketInsertFields}},
		{"dr-backup", `{"name":"example-dr","location":"US-EAST1","lifecycle":{"rule":[{"action":{"type":"Delete"},"condition":{"age":30}}]}}`,
			http.MethodPost, "storage.googleapis.com", "/storage/v1/b", map[string]string{"project": "example-project", "enableObjectRetention": "false", "fields": backupBucketInsertFields}},
		{"backup-iam", `{"bindings":[{"role":"roles/storage.objectUser","members":["serviceAccount:w@example-project.iam.gserviceaccount.com"]}],"etag":"CAE=","version":3}`,
			http.MethodPut, "storage.googleapis.com", "/storage/v1/b/example-backups/iam", nil},
		{"backup-deny", `{"displayName":"CtrlDB backup guard","rules":[{"denyRule":{"deniedPrincipals":["principalSet://goog/public:all"],"deniedPermissions":["storage.googleapis.com/objects.delete"]}}]}`,
			http.MethodPost, "iam.googleapis.com", "/v2/policies/cloudresourcemanager.googleapis.com%252Fprojects%252F123456789/denypolicies", map[string]string{"policyId": "ctrldb-staging-backup-home"}},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			reply := `{"name":"operations/example-` + c.kind + `","done":false}`
			reader, requests, bodies := backupStorageInsertFixture(t, []drReply{{200, reply}})
			raw, err := reader.insertBackupStorage(context.Background(), backupStorageInsertTarget(c.kind, c.body))
			if err != nil || string(raw) != reply {
				t.Fatalf("insert %s: %s %v", c.kind, raw, err)
			}
			if len(*requests) != 1 {
				t.Fatalf("%d requests", len(*requests))
			}
			r := (*requests)[0]
			if r.Method != c.method || r.URL.Host != c.host || r.URL.EscapedPath() != c.path {
				t.Fatalf("request %s %s%s", r.Method, r.URL.Host, r.URL.EscapedPath())
			}
			for k, v := range c.query {
				if r.URL.Query().Get(k) != v {
					t.Fatalf("query %s=%q, want %q", k, r.URL.Query().Get(k), v)
				}
			}
			if !sameJSON(t, (*bodies)[0], c.body) {
				t.Fatalf("body %s, want %s", (*bodies)[0], c.body)
			}
		})
	}
}

// TestGoogleBackupStorageInsertUncertainOutcomeIsNotRetried checks that a
// failed or unanswered write is reported as an unknown outcome after exactly
// one dispatch, so the caller's journal decides instead of a client retry.
func TestGoogleBackupStorageInsertUncertainOutcomeIsNotRetried(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusInternalServerError, http.StatusTooManyRequests} {
		reader, requests, _ := backupStorageInsertFixture(t, []drReply{{status, `{"error":{"code":` + jsonInt(status) + `,"message":"unavailable"}}`}, {200, `{}`}})
		raw, err := reader.insertBackupStorage(context.Background(), backupStorageInsertTarget("backup-tag-key", `{"parent":"projects/123456789","shortName":"ctrldb-backup"}`))
		want := `{"category":"http","httpStatus":` + jsonInt(status) + `,"outcome":"unknown","schema":"BackupStorageFailureV1"}`
		if err == nil || string(raw) != want || len(*requests) != 1 {
			t.Fatalf("status %d: %s %v after %d requests", status, raw, err, len(*requests))
		}
	}
}

func jsonInt(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

// TestGoogleBackupStorageInsertRefusesUnreviewedTargetsBeforeDispatch checks
// that malformed targets and bodies never reach the provider.
func TestGoogleBackupStorageInsertRefusesUnreviewedTargetsBeforeDispatch(t *testing.T) {
	valid := backupStorageInsertTarget("backup-tag-binding", `{"parent":"//storage.googleapis.com/projects/_/buckets/example-backups","tagValue":"tagValues/222"}`)
	cases := map[string]sdkBackupStorageTarget{
		"unknown kind":          func() sdkBackupStorageTarget { x := valid; x.Kind = "backup-object"; return x }(),
		"unknown body field":    backupStorageInsertTarget("backup-tag-key", `{"parent":"projects/123456789","shortName":"ctrldb-backup","unreviewed":true}`),
		"trailing body":         backupStorageInsertTarget("backup-tag-key", `{"parent":"projects/123456789","shortName":"ctrldb-backup"} {}`),
		"binding without place": func() sdkBackupStorageTarget { x := valid; x.Location = ""; return x }(),
		"binding bad region":    func() sdkBackupStorageTarget { x := valid; x.Location = "us central1"; return x }(),
		"binding with bucket":   func() sdkBackupStorageTarget { x := valid; x.Bucket = "example-backups"; return x }(),
		"iam bad bucket": func() sdkBackupStorageTarget {
			x := backupStorageInsertTarget("backup-iam", `{"bindings":[]}`)
			x.Bucket = "Example_Backups/"
			return x
		}(),
		"deny foreign parent": func() sdkBackupStorageTarget {
			x := backupStorageInsertTarget("backup-deny", `{"displayName":"x"}`)
			x.Parent = "policies/cloudresourcemanager.googleapis.com%2Forganizations%2F1/denypolicies"
			return x
		}(),
		"missing request id": func() sdkBackupStorageTarget { x := valid; x.RequestID = ""; return x }(),
	}
	for name, target := range cases {
		t.Run(name, func(t *testing.T) {
			reader, requests, _ := backupStorageInsertFixture(t, nil)
			if raw, err := reader.insertBackupStorage(context.Background(), target); err == nil || len(*requests) != 0 {
				t.Fatalf("accepted %s after %d requests", raw, len(*requests))
			}
		})
	}
}
