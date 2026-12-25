// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func googleServiceAccountItem(email string) string {
	id := "123456789012345678901"
	if strings.HasPrefix(email, "123456789-compute") {
		id = "223456789012345678901"
	}
	return `{"email":"` + email + `","projectId":"example-project","uniqueId":"` + id + `"}`
}

func serviceAccountPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "iam.googleapis.com" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/v1/projects/example-project/serviceAccounts" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleServiceAccountsProjection || request.URL.Query().Get("pageSize") != "100" {
			t.Fatal("wrong service request identity, scope, or projection")
		}
		if index >= len(pages) {
			t.Fatal("unexpected service retry/page")
		}
		code := 200
		if index < len(statuses) {
			code = statuses[index]
		}
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGoogleServiceAccountsPaginationAndCanonicalMapping(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := serviceAccountPagesFixture(t, reader, []string{`{"accounts":[` + googleServiceAccountItem("fixture@example-project.iam.gserviceaccount.com") + `],"nextPageToken":"page-two"}`, `{"accounts":[` + googleServiceAccountItem("123456789-compute@developer.gserviceaccount.com") + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "iam.googleapis.com" && *calls == 1 && request.URL.Query().Get("pageToken") != "page-two" {
			t.Fatal("pagination token lost")
		}
		return base.RoundTrip(request)
	})
	client := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := client.readServiceAccounts(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(got) != 2 || *calls != 2 {
		t.Fatal("mapping failed", err, *calls)
	}
	for i, item := range got {
		wantID := []string{"123456789012345678901", "223456789012345678901"}[i]
		if item.Kind != observation.ResourceServiceAccount || item.ImmutableID != wantID || item.ProviderID != "projects/example-project/serviceAccounts/"+item.Name {
			t.Fatal("immutable identity changed")
		}
	}

}

func TestGoogleServiceAccountsRejectsIncompleteAndAmbiguousLists(t *testing.T) {
	item := googleServiceAccountItem("123456789-compute@developer.gserviceaccount.com")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive provider text"}}`}, []int{403}},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"accounts":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate service", []string{`{"accounts":[` + item + `],"nextPageToken":"next"}`, `{"accounts":[` + item + `]}`}, nil},
		{"null", []string{`null`}, nil},
		{"null list", []string{`{"accounts":null}`}, nil},
		{"null entry", []string{`{"accounts":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"duplicate key", []string{`{"accounts":[],"accounts":[]}`}, nil},
		{"missing identity", []string{`{"accounts":[{}]}`}, nil},
		{"numeric ID", []string{`{"accounts":[` + strings.ReplaceAll(item, `"223456789012345678901"`, `223456789012345678901`) + `]}`}, nil},
		{"foreign", []string{`{"accounts":[` + strings.ReplaceAll(item, "example-project", "foreign-project") + `]}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := serviceAccountPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.serviceAccounts(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("partial/invalid list accepted or retried: %v calls=%d", err, *calls)
			}
		})
	}
}

func TestGoogleServiceAccountsEmptyAndFreshRead(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := serviceAccountPagesFixture(t, reader, []string{`{}`, `{"accounts":[]}`, `{}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) {
		t.Helper()
		started := time.Now()
		raw, err := c.serviceAccounts(ctx, target)
		if time.Since(started) > time.Second {
			t.Fatal("caller deadline was not propagated")
		}
		if err != nil || string(raw) != "[]" || *calls != want {
			t.Fatalf("empty/fresh %s %v calls=%d", raw, err, *calls)
		}
	}
	check(context.Background(), 1)
	check(context.Background(), 1)
	check(withFreshReads(context.Background()), 2)
	noteProviderMutation("service")
	check(context.Background(), 3)
	now = now.Add(readDedupWindow)
	check(context.Background(), 4)
}

func TestGoogleServiceAccountsDeadlineAndIdentityFailure(t *testing.T) {
	for _, mode := range []string{"identity", "number", "deadline", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			user := identityUserFixture
			if mode == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			reader, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			calls := 0
			base := reader.base
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "iam.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			c := &ReadClient{googleIdentity: reader, commandTimeout: 100 * time.Millisecond, clock: runTestClock}
			target := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if mode == "number" {
				target.projectNumber = "987654321"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			started := time.Now()
			raw, err := c.serviceAccounts(ctx, target)
			if time.Since(started) > time.Second {
				t.Fatal("caller deadline was not propagated")
			}
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("identity/deadline did not stop service read", err, calls)
			}
		})
	}
}

func TestGoogleServiceAccountsInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	target := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if target.Account == "" || target.Project == "" || target.ProjectNumber == "" {
		t.Fatal("explicit live identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	raw, err := newGoogleIdentityReader(filename).serviceAccounts(ctx, target)
	var values []serviceAccountWire
	if err != nil || json.Unmarshal(raw, &values) != nil || values == nil {
		t.Fatal("official service compatibility check failed")
	}
}

func TestGoogleServiceAccountsPinsVerifiedCredentials(t *testing.T) {
	reader, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := serviceAccountPagesFixture(t, reader, []string{`{}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		response, err := base.RoundTrip(request)
		if request.URL.Host == "cloudresourcemanager.googleapis.com" {
			// A concurrent ADC replacement must not change this verified operation.
			changed := strings.ReplaceAll(identityADCFixture, "fictional-refresh", "other-refresh")
			if err := os.WriteFile(reader.filename, []byte(changed), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return response, err
	})
	raw, err := reader.serviceAccounts(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
	if err != nil || string(raw) != "[]" || *calls != 1 || counts[0] != 1 {
		t.Fatal("credential selection changed during operation", err)
	}
}

func TestGoogleServiceAccountsTransportRejectsMutationAndRetarget(t *testing.T) {
	for _, url := range []string{"https://iam.googleapis.com/v1/projects/999/services", "https://other.invalid/v1/projects/example-project/serviceAccounts", "http://iam.googleapis.com/v1/projects/example-project/serviceAccounts", "https://iam.googleapis.com/v1/projects/example-project/serviceAccounts:enable"} {
		for _, method := range []string{"GET", "POST"} {
			transport := &googleServiceAccountsHTTP{parent: "projects/example-project", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid capability dispatched"); return nil, nil })}
			req, _ := http.NewRequest(method, url+"?pageSize=100&alt=json&prettyPrint=false&fields=accounts(email,projectId,uniqueId),nextPageToken", nil)
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe request accepted")
			}
		}
	}
}

func TestGoogleServiceAccountsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "iam.googleapis.com" || req.URL.Query().Get("fields") != googleServiceAccountsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("invalid HTTPS request")
					w.WriteHeader(400)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://other.invalid/sensitive")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, `{"accounts":[`+googleServiceAccountItem("123456789-compute@developer.gserviceaccount.com")+`]}`)
			}))
			defer server.Close()
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := reader.base
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "iam.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			reader.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := reader.serviceAccounts(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS service observation failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS retried or caller cancellation lost", calls.Load())
			}
		})
	}
}

func TestGoogleServiceAccountsAggregateResponseBound(t *testing.T) {
	calls := 0
	transport := &googleServiceAccountsHTTP{parent: "projects/example-project", bytes: readStdoutLimit - 3, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
	})}
	// Leave three bytes of the real cumulative allowance. Each valid empty page
	// is two bytes: the first fits, the next must exhaust the same allowance.
	req, _ := http.NewRequest("GET", "https://iam.googleapis.com/v1/projects/example-project/serviceAccounts?pageSize=100&alt=json&prettyPrint=false&fields=accounts(email,projectId,uniqueId),nextPageToken", nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("first bounded page failed")
	}
	_ = response.Body.Close()
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("aggregate response bound reset between pages")
	}
}
