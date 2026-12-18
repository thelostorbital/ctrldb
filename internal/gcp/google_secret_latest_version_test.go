// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

const latestVersionFixture = `{"name":"projects/123456789/secrets/ctrldb-staging-access-ca/versions/2","createTime":"2026-11-29T09:00:00Z","state":1,"etag":"\"abc\"","clientSpecifiedPayloadChecksum":true,"replicationStatus":{"userManaged":{"replicas":[{"location":"us-central1"}]}}}`

func latestVersionReader(t *testing.T, status int, body string) (*googleIdentityReader, *[]*http.Request) {
	t.Helper()
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, requests := reader.base, []*http.Request{}
	reader.base = identityRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "secretmanager.googleapis.com" {
			return base.RoundTrip(r)
		}
		requests = append(requests, r)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	return reader, &requests
}

func latestVersionTarget() googleSecretLatestVersionTarget {
	return googleSecretLatestVersionTarget{googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, "ctrldb-staging-access-ca"}
}

func TestGoogleSecretLatestVersionReadsMetadataOnce(t *testing.T) {
	reader, requests := latestVersionReader(t, 200, latestVersionFixture)
	raw, err := reader.secretLatestVersion(context.Background(), latestVersionTarget())
	if err != nil {
		t.Fatal(err)
	}
	// The legacy printer's shape, with the numeric state spelled as the SDK did.
	if !strings.Contains(string(raw), `"state": "ENABLED"`) || !strings.Contains(string(raw), `"name": "projects/123456789/secrets/ctrldb-staging-access-ca/versions/2"`) || !strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("%s", raw)
	}
	if len(*requests) != 1 {
		t.Fatal("not exactly one request", len(*requests))
	}
	r := (*requests)[0]
	q := r.URL.Query()
	if r.Method != http.MethodGet || r.URL.EscapedPath() != "/v1/projects/example-project/secrets/ctrldb-staging-access-ca/versions/latest" || q.Get("fields") != googleSecretLatestVersionProjection || q.Get("$alt") != "json;enum-encoding=int" || len(q) != 2 || r.Header.Get("X-Goog-User-Project") != "example-project" {
		t.Fatal("request changed", r.Method, r.URL)
	}
	for name, body := range map[string]string{
		"foreign project": strings.Replace(latestVersionFixture, "123456789", "987654321", 1),
		"other secret":    strings.Replace(latestVersionFixture, "access-ca/", "access-other/", 1),
		"alias name":      strings.Replace(latestVersionFixture, "/versions/2", "/versions/latest", 1),
		"unknown field":   strings.Replace(latestVersionFixture, `"etag"`, `"payload":"x","etag"`, 1),
		"unknown state":   strings.Replace(latestVersionFixture, `"state":1`, `"state":9`, 1),
		"duplicate key":   strings.Replace(latestVersionFixture, `"state":1`, `"state":1,"state":2`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			reader, _ := latestVersionReader(t, 200, body)
			if raw, err := reader.secretLatestVersion(context.Background(), latestVersionTarget()); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
	for _, status := range []int{403, 404, 503} {
		reader, requests := latestVersionReader(t, status, `{"error":{"code":1}}`)
		if _, err := reader.secretLatestVersion(context.Background(), latestVersionTarget()); err == nil || len(*requests) != 1 {
			t.Fatal("error status accepted or retried", status, len(*requests))
		}
	}
	bad := latestVersionTarget()
	bad.Secret = "../other"
	reader, requests = latestVersionReader(t, 200, latestVersionFixture)
	if _, err := reader.secretLatestVersion(context.Background(), bad); err == nil || len(*requests) != 0 {
		t.Fatal("invalid secret reached the provider")
	}
}
