// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type drReply struct {
	status int
	body   string
}

// drTransferReaderFixture answers transfer, IAM and storage requests in
// order; identity requests go to the identity fixture.
func drTransferReaderFixture(t *testing.T, replies []drReply) (*googleIdentityReader, *[]*http.Request, *[]string) {
	t.Helper()
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, requests, bodies, pending := reader.base, []*http.Request{}, []string{}, append([]drReply(nil), replies...)
	reader.base = identityRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "storagetransfer.googleapis.com", "iam.googleapis.com", "storage.googleapis.com", "oslogin.googleapis.com", "compute.googleapis.com":
		default:
			return base.RoundTrip(r)
		}
		if len(pending) == 0 || r.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unexpected DR request", r.Method, r.URL)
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

func drReadTarget(kind, name, prefix string) drTransferReadTarget {
	return drTransferReadTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789", Kind: kind, Name: name, Prefix: prefix}
}

func TestGoogleDRTransferReadsEmitTheClosedEnvelope(t *testing.T) {
	job := "transferJobs/ctrldb-staging-dr-0123456789ab"
	cases := []struct {
		name    string
		target  drTransferReadTarget
		replies []drReply
		method  string
		path    string
		want    string
	}{
		{"agent", drReadTarget("agent", "", ""), []drReply{{200, `{"accountEmail":"project-123456789@storage-transfer-service.iam.gserviceaccount.com","subjectId":"1"}`}}, "GET", "/v1/googleServiceAccounts/example-project", `"agent":{"accountEmail":"project-123456789@storage-transfer-service.iam.gserviceaccount.com","subjectId":"1"}`},
		{"absent job", drReadTarget("job", job, ""), []drReply{{404, `{"error":{"code":404}}`}}, "GET", "/v1/" + job, `"job":null`},
		{"job", drReadTarget("job", job, ""), []drReply{{200, `{"name":"` + job + `","status":"ENABLED"}`}}, "GET", "/v1/" + job, `"job":{"name":"` + job + `","status":"ENABLED"}`},
		{"operation", drReadTarget("operation", "transferOperations/op-1", ""), []drReply{{200, `{"name":"transferOperations/op-1","done":true}`}}, "GET", "/v1/transferOperations/op-1", `"operation":{"done":true,"name":"transferOperations/op-1"}`},
		{"identity policy", drReadTarget("identity-policy", "1234567890123", ""), []drReply{{200, `{"etag":"BwX=","version":1}`}}, "POST", "/v1/projects/example-project/serviceAccounts/1234567890123:getIamPolicy", `"policy":{"etag":"BwX=","version":1}`},
		{"objects", drReadTarget("objects", "home-bucket", "backups/"), []drReply{
			{200, `{"items":[{"name":"backups/b","size":"7","crc32c":"AAAA","timeCreated":"2026-11-29T10:00:00Z","md5Hash":"x"}],"nextPageToken":"p2"}`},
			{200, `{"items":[{"name":"backups/a","size":"3","crc32c":"BBBB","timeCreated":"2026-11-29T09:00:00Z"}]}`},
		}, "GET", "/storage/v1/b/home-bucket/o", `"objects":[{"crc32c":"BBBB","created":"2026-11-29T09:00:00Z","name":"backups/a","size":"3"},{"crc32c":"AAAA","created":"2026-11-29T10:00:00Z","name":"backups/b","size":"7"}]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader, requests, _ := drTransferReaderFixture(t, tc.replies)
			raw, err := reader.drTransferRead(context.Background(), tc.target)
			if err != nil {
				t.Fatal(err)
			}
			value, err := parseDRTransferRead(raw, tc.target)
			if err != nil || !strings.Contains(string(raw), tc.want) || !strings.Contains(string(raw), `"schema":"StorageTransferReadV1"`) || len(value) == 0 {
				t.Fatalf("%s %v", raw, err)
			}
			first := (*requests)[0]
			if first.Method != tc.method || first.URL.EscapedPath() != tc.path {
				t.Fatal("request changed", first.Method, first.URL)
			}
			q := first.URL.Query()
			switch tc.name {
			case "job", "absent job":
				if q.Get("projectId") != "example-project" {
					t.Fatal("job project missing")
				}
			case "identity policy":
				if q.Get("options.requestedPolicyVersion") != "3" {
					t.Fatal("policy version missing", first.URL)
				}
			case "objects":
				if q.Get("prefix") != "backups/" || q.Get("maxResults") != "1000" || (*requests)[1].URL.Query().Get("pageToken") != "p2" {
					t.Fatal("listing changed", first.URL)
				}
			}
		})
	}
	for name, tc := range map[string]struct {
		target  drTransferReadTarget
		replies []drReply
	}{
		"agent extra field":  {drReadTarget("agent", "", ""), []drReply{{200, `{"accountEmail":"a","other":1}`}}},
		"job denied":         {drReadTarget("job", job, ""), []drReply{{403, `{"error":{"code":403}}`}}},
		"foreign object":     {drReadTarget("objects", "home-bucket", "backups/"), []drReply{{200, `{"items":[{"name":"other/a","size":"1","crc32c":"A","timeCreated":"t"}]}`}}},
		"object no checksum": {drReadTarget("objects", "home-bucket", "backups/"), []drReply{{200, `{"items":[{"name":"backups/a","size":"1","timeCreated":"t"}]}`}}},
		"repeated token":     {drReadTarget("objects", "home-bucket", "backups/"), []drReply{{200, `{"nextPageToken":"x"}`}, {200, `{"nextPageToken":"x"}`}}},
	} {
		t.Run(name, func(t *testing.T) {
			reader, _, _ := drTransferReaderFixture(t, tc.replies)
			if raw, err := reader.drTransferRead(context.Background(), tc.target); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
}

func TestGoogleDRTransferWritesDispatchTheReviewedBodyOnce(t *testing.T) {
	agent := "serviceAccount:project-123456789@storage-transfer-service.iam.gserviceaccount.com"
	delegation, _ := json.Marshal(map[string]any{"policy": map[string]any{"etag": "BwX=", "bindings": []map[string]any{{"role": "roles/iam.serviceAccountTokenCreator", "members": []string{agent}}}}})
	job := `{"name":"transferJobs/ctrldb-staging-dr-0123456789ab","description":"CtrlDB staging independent DR mirror","projectId":"example-project","serviceAccount":"t@example-project.iam.gserviceaccount.com","status":"ENABLED","schedule":{"scheduleStartDate":{"year":2026,"month":11,"day":29},"startTimeOfDay":{"hours":10,"minutes":7},"repeatInterval":"3600s"},"transferSpec":{"gcsDataSource":{"bucketName":"home","path":"backups/"},"gcsDataSink":{"bucketName":"dr","path":"backups/"},"transferOptions":{"overwriteWhen":"DIFFERENT","deleteObjectsFromSourceAfterTransfer":false,"deleteObjectsUniqueInSink":true}}}`
	for _, tc := range []struct {
		target drTransferWriteTarget
		path   string
		want   string
	}{
		{drTransferWriteTarget{Account: "operator@example.com", Project: "example-project", Kind: "delegation", Name: "1234567890123", RequestID: "00000000-0000-4000-8000-000000000000", Body: delegation}, "/v1/projects/example-project/serviceAccounts/1234567890123:setIamPolicy", string(delegation)},
		{drTransferWriteTarget{Account: "operator@example.com", Project: "example-project", Kind: "job", RequestID: "00000000-0000-4000-8000-000000000000", Body: json.RawMessage(job)}, "/v1/transferJobs", job},
	} {
		t.Run(tc.target.Kind, func(t *testing.T) {
			before := mutationVersion([]string{"transfer"})
			reader, requests, bodies := drTransferReaderFixture(t, []drReply{{200, `{"ok":true}`}})
			raw, err := reader.drTransferMutation(context.Background(), tc.target)
			if err != nil || string(raw) != `{"ok":true}` || len(*requests) != 1 || (*requests)[0].Method != http.MethodPost || (*requests)[0].URL.EscapedPath() != tc.path || mutationVersion([]string{"transfer"}) != before+1 {
				t.Fatal("write changed", err, raw)
			}
			var got, want any
			if json.Unmarshal([]byte((*bodies)[0]), &got) != nil || json.Unmarshal([]byte(tc.want), &want) != nil {
				t.Fatal("body")
			}
			gotRaw, _ := json.Marshal(got)
			wantRaw, _ := json.Marshal(want)
			if string(gotRaw) != string(wantRaw) {
				t.Fatalf("sent %s want %s", gotRaw, wantRaw)
			}
		})
	}
	reader, _, _ := drTransferReaderFixture(t, []drReply{{503, `{"error":{"code":503}}`}})
	target := drTransferWriteTarget{Account: "operator@example.com", Project: "example-project", Kind: "job", RequestID: "00000000-0000-4000-8000-000000000000", Body: json.RawMessage(job)}
	if raw, err := reader.drTransferMutation(context.Background(), target); err == nil || string(raw) != `{"category":"http","httpStatus":503,"outcome":"unknown","schema":"StorageTransferMutationFailureV1"}` {
		t.Fatalf("uncertain write %s %v", raw, err)
	}
}
