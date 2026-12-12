// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestProviderTraceHTTPRecordsEachRequestWithoutBodiesOrPrincipals(t *testing.T) {
	secretBody := "fictional-secret-payload-value"
	calls := 0
	base := identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		switch {
		case strings.Contains(req.URL.Path, "transport-failure"):
			return nil, errors.New("fictional transport failure")
		case strings.Contains(req.URL.Path, "denied"):
			return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"` + secretBody + `"}}`)), Request: req}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(secretBody)), Request: req}, nil
	})
	transport := providerTraceHTTP{base: base}
	send := func(ctx context.Context, method, rawURL, body string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer fictional-token-value")
		return transport.RoundTrip(req)
	}

	// Disabled: the request passes through untouched and nothing is written.
	if resp, err := send(context.Background(), http.MethodGet, "https://compute.googleapis.com/compute/v1/projects/p/zones", ""); err != nil || resp.StatusCode != 200 {
		t.Fatal("disabled trace changed the request", err)
	}

	path := enableTestProviderTrace(t)
	resp, err := send(context.Background(), http.MethodGet, "https://oslogin.googleapis.com/v1/users/operator@example.com/loginProfile?projectId=p&fields=name", "")
	if err != nil || resp.StatusCode != 200 {
		t.Fatal("trace changed a successful read", err)
	}
	if got, _ := io.ReadAll(resp.Body); string(got) != secretBody {
		t.Fatal("trace consumed or altered the response body")
	}
	if resp, err = send(context.Background(), http.MethodPost, "https://secretmanager.googleapis.com/v1/projects/p/secrets/s:addVersion", secretBody); err != nil || resp.StatusCode != 200 {
		t.Fatal("trace changed a mutation", err)
	}
	if resp, err = send(context.Background(), http.MethodGet, "https://iam.googleapis.com/v1/projects/p/serviceAccounts/app%40p.iam.gserviceaccount.com/denied", ""); err != nil || resp.StatusCode != 403 {
		t.Fatal("trace changed a denial", err)
	}
	if _, err = send(context.Background(), http.MethodDelete, "https://storage.googleapis.com/storage/v1/b/b/o/transport-failure", ""); err == nil {
		t.Fatal("trace hid a transport failure")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	failing := providerTraceHTTP{base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) { return nil, req.Context().Err() })}
	req, _ := http.NewRequestWithContext(canceled, http.MethodGet, "https://compute.googleapis.com/compute/v1/projects/p/regions", nil)
	if _, err = failing.RoundTrip(req); err == nil {
		t.Fatal("canceled request reported success")
	}
	if calls != 5 {
		t.Fatal("trace dispatched a request more or less than once", calls)
	}

	records := readProviderTrace(t, path)
	if len(records) != 5 {
		t.Fatal("expected one record per traced request", len(records))
	}
	want := []struct {
		command, mutation, failure string
		exit                       int
	}{
		{"GET oslogin.googleapis.com/v1/users/<principal>/loginProfile query-keys:fields(1),projectId(1)", "", "", 0},
		{"POST secretmanager.googleapis.com/v1/projects/p/secrets/s:addVersion", "POST", "", 0},
		{"GET iam.googleapis.com/v1/projects/p/serviceAccounts/<principal>/denied", "", "http-403", 403},
		{"DELETE storage.googleapis.com/storage/v1/b/b/o/transport-failure", "DELETE", "other", -1},
		{"GET compute.googleapis.com/compute/v1/projects/p/regions", "", "canceled", -1},
	}
	for i, r := range records {
		if r.Path != "google-http" || strings.Join(r.Command, " ") != want[i].command || r.Mutation != want[i].mutation ||
			r.Failure != want[i].failure || r.ExitCode != want[i].exit || r.StartedAt.IsZero() || r.Milliseconds < 0 || r.Stdout != "" || r.StdoutBytes != 0 {
			t.Fatal("unexpected trace record", i, r)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{secretBody, "fictional-token-value", "operator@example.com", "app%40p", "fictional transport failure", "projectId=p"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal("trace recorded a body, credential, principal or query value", forbidden)
		}
	}
}

func TestEveryOfficialClientSendsThroughTheTraceTransport(t *testing.T) {
	reader := newGoogleIdentityReader("/nonexistent/adc.json")
	// The read retry sits outside the trace so that every attempt is traced.
	retry, ok := reader.base.(providerReadRetry)
	if !ok {
		t.Fatal("official clients bypass the transient read retry")
	}
	traced, ok := retry.base.(providerTraceHTTP)
	if !ok {
		t.Fatal("official clients bypass the provider trace transport")
	}
	if _, ok := traced.base.(*http.Transport); !ok {
		t.Fatal("trace transport does not wrap the network transport")
	}
}
