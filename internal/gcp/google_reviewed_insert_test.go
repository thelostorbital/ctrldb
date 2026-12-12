// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// reviewedInsertWant is the reviewed body with the members the adapter binds
// by numeric ID replaced, as the provider must receive it.
func reviewedInsertWant(t *testing.T, body []byte, edit func(map[string]any)) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(doc)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestGoogleReviewedInsertsDispatchOnceAtTheOfficialClient checks the control
// and audit bucket inserts and the network, subnet and router inserts at the
// official-client boundary: one request with the exact method, host, escaped
// path and query, the reviewed body (false and zero values included) with the
// parents bound by numeric ID, the selected project billed, and the
// provider's raw answer returned.
func TestGoogleReviewedInsertsDispatchOnceAtTheOfficialClient(t *testing.T) {
	const operation = `{"kind":"compute#operation","id":"9001","name":"operation-1","status":"RUNNING"}`
	bucketQuery := map[string]string{"project": "example-project", "enableObjectRetention": "false", "fields": reviewedBucketInsertFields}
	cases := []struct {
		name  string
		call  func(*googleIdentityReader) ([]byte, error)
		reply string
		path  string
		query map[string]string
		want  string
	}{
		{name: "control bucket", path: "/storage/v1/b", query: bucketQuery, reply: `{"name":"control"}`,
			call: func(r *googleIdentityReader) ([]byte, error) {
				target := controlBucketInsertTargetFixture(t)
				target.Account, target.Project = "operator@example.com", "example-project"
				return r.insertReviewedBucket(context.Background(), target, "2592000", "ControlBucketInsertFailureV1")
			},
			want: reviewedInsertWant(t, controlBucketInsertTargetFixture(t).Body, nil)},
		{name: "audit bucket", path: "/storage/v1/b", query: bucketQuery, reply: `{"name":"audit"}`,
			call: func(r *googleIdentityReader) ([]byte, error) {
				target := sdkControlBucketInsertTarget(auditBucketInsertTargetFixture(t))
				target.Account, target.Project = "operator@example.com", "example-project"
				return r.insertReviewedBucket(context.Background(), target, "0", "AuditBucketInsertFailureV1")
			},
			want: reviewedInsertWant(t, auditBucketInsertTargetFixture(t).Body, nil)},
		{name: "network", path: "/compute/v1/projects/example-project/global/networks", reply: operation,
			query: map[string]string{"requestId": "11111111-2222-4333-8444-555555555555"},
			call: func(r *googleIdentityReader) ([]byte, error) {
				target := networkInsertTargetFixture(t)
				target.Account = "operator@example.com"
				return r.insertNetwork(context.Background(), target)
			},
			want: reviewedInsertWant(t, networkInsertTargetFixture(t).Body, nil)},
		{name: "subnet", path: "/compute/v1/projects/example-project/regions/us-central1/subnetworks", reply: operation,
			query: map[string]string{"requestId": "11111111-2222-4333-8444-555555555555"},
			call: func(r *googleIdentityReader) ([]byte, error) {
				target := subnetInsertTargetFixture(t)
				target.Account = "operator@example.com"
				return r.insertSubnet(context.Background(), target)
			},
			want: reviewedInsertWant(t, subnetInsertTargetFixture(t).Body, func(doc map[string]any) {
				doc["network"] = "projects/example-project/global/networks/2001"
			})},
		{name: "router", path: "/compute/v1/projects/example-project/regions/us-central1/routers", reply: operation,
			query: map[string]string{"requestId": "11111111-2222-4333-8444-555555555555"},
			call: func(r *googleIdentityReader) ([]byte, error) {
				target := routerTargetFixture(t)
				target.Account = "operator@example.com"
				return r.insertRouter(context.Background(), target)
			},
			want: reviewedInsertWant(t, routerTargetFixture(t).Body, func(doc map[string]any) {
				doc["network"] = "projects/example-project/global/networks/2001"
				nat := doc["nats"].([]any)[0].(map[string]any)
				for i, s := range nat["subnetworks"].([]any) {
					s.(map[string]any)["name"] = "projects/example-project/regions/us-central1/subnetworks/" + []string{"3001", "3002"}[i]
				}
			})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader, requests, bodies := backupStorageInsertFixture(t, []drReply{{200, c.reply}})
			raw, err := c.call(reader)
			if err != nil || string(raw) != c.reply {
				t.Fatalf("insert: %s %v", raw, err)
			}
			if len(*requests) != 1 {
				t.Fatalf("%d requests", len(*requests))
			}
			r := (*requests)[0]
			host := "compute.googleapis.com"
			if c.path == "/storage/v1/b" {
				host = "storage.googleapis.com"
			}
			if r.Method != http.MethodPost || r.URL.Host != host || r.URL.EscapedPath() != c.path {
				t.Fatalf("request %s %s%s", r.Method, r.URL.Host, r.URL.EscapedPath())
			}
			for k, v := range c.query {
				if r.URL.Query().Get(k) != v {
					t.Fatalf("query %s=%q, want %q", k, r.URL.Query().Get(k), v)
				}
			}
			if !sameJSON(t, (*bodies)[0], c.want) {
				t.Fatalf("body %s, want %s", (*bodies)[0], c.want)
			}
		})
	}
}

// TestGoogleReviewedInsertsReportUnknownOutcomeWithoutRetry checks that a
// failed insert is one dispatch reported as an unknown outcome.
func TestGoogleReviewedInsertsReportUnknownOutcomeWithoutRetry(t *testing.T) {
	reader, requests, _ := backupStorageInsertFixture(t, []drReply{{503, `{"error":{"code":503,"message":"unavailable"}}`}, {200, `{}`}})
	target := networkInsertTargetFixture(t)
	target.Account = "operator@example.com"
	raw, err := reader.insertNetwork(context.Background(), target)
	if err == nil || string(raw) != `{"category":"http","httpStatus":503,"outcome":"unknown","schema":"NetworkInsertFailureV1"}` || len(*requests) != 1 {
		t.Fatalf("%s %v after %d requests", raw, err, len(*requests))
	}
	reader, requests, _ = backupStorageInsertFixture(t, []drReply{{503, `{"error":{"code":503,"message":"unavailable"}}`}, {200, `{}`}})
	bucket := controlBucketInsertTargetFixture(t)
	bucket.Account, bucket.Project = "operator@example.com", "example-project"
	raw, err = reader.insertReviewedBucket(context.Background(), bucket, "2592000", "ControlBucketInsertFailureV1")
	if err == nil || string(raw) != `{"category":"http","httpStatus":503,"outcome":"unknown","schema":"ControlBucketInsertFailureV1"}` || len(*requests) != 1 {
		t.Fatalf("%s %v after %d requests", raw, err, len(*requests))
	}
}

// TestGoogleReviewedInsertsRefuseUnreviewedTargetsBeforeDispatch checks that
// the adapters revalidate their targets and never reach the provider with an
// unreviewed body or retention profile.
func TestGoogleReviewedInsertsRefuseUnreviewedTargetsBeforeDispatch(t *testing.T) {
	cases := map[string]func(*googleIdentityReader) ([]byte, error){
		"bucket wrong soft delete": func(r *googleIdentityReader) ([]byte, error) {
			target := controlBucketInsertTargetFixture(t)
			target.Account, target.Project = "operator@example.com", "example-project"
			return r.insertReviewedBucket(context.Background(), target, "0", "ControlBucketInsertFailureV1")
		},
		"bucket unreviewed profile": func(r *googleIdentityReader) ([]byte, error) {
			target := controlBucketInsertTargetFixture(t)
			target.Account, target.Project = "operator@example.com", "example-project"
			return r.insertReviewedBucket(context.Background(), target, "604800", "ControlBucketInsertFailureV1")
		},
		"network auto subnets": func(r *googleIdentityReader) ([]byte, error) {
			target := networkInsertTargetFixture(t)
			target.Account = "operator@example.com"
			target.Body = []byte(`{"name":"ctrldb-example-network","autoCreateSubnetworks":true,"routingConfig":{"routingMode":"REGIONAL"},"mtu":1460}`)
			return r.insertNetwork(context.Background(), target)
		},
		"subnet named parent": func(r *googleIdentityReader) ([]byte, error) {
			target := subnetInsertTargetFixture(t)
			target.Account, target.NetworkID = "operator@example.com", "ctrldb-example-network"
			return r.insertSubnet(context.Background(), target)
		},
		"router one subnet": func(r *googleIdentityReader) ([]byte, error) {
			target := routerTargetFixture(t)
			target.Account, target.SubnetIDs = "operator@example.com", []string{"3001"}
			return r.insertRouter(context.Background(), target)
		},
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			reader, requests, _ := backupStorageInsertFixture(t, nil)
			if raw, err := call(reader); err == nil || len(*requests) != 0 {
				t.Fatalf("accepted %s after %d requests", raw, len(*requests))
			}
		})
	}
}
