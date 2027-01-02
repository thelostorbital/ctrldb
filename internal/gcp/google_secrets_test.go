// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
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

func googleSecretItem(name string) string {
	return `{"name":"projects/123456789/secrets/` + name + `"}`
}

func secretPagesFixture(t *testing.T, reader *googleIdentityReader, pages []string, statuses []int) *int {
	t.Helper()
	base := reader.base
	calls := new(int)
	reader.base = identityRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "secretmanager.googleapis.com" || request.URL.Path != "/v1/projects/example-project/secrets" {
			return base.RoundTrip(request)
		}
		index := *calls
		*calls++
		if request.Method != "GET" || request.URL.Path != "/v1/projects/example-project/secrets" || request.Header.Get("X-Goog-User-Project") != "example-project" || request.Header.Get("Authorization") != "Bearer fictional-access" || request.URL.Query().Get("fields") != googleSecretsProjection || request.URL.Query().Get("pageSize") != "100" || request.URL.Query().Has("filter") || request.URL.Query().Has("returnPartialSuccess") {
			t.Fatal("incorrect secret request")
		}
		if index >= len(pages) {
			t.Fatal("unexpected secret retry/page")
		}
		status := 200
		if index < len(statuses) {
			status = statuses[index]
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(pages[index])), Request: request}, nil
	})
	return calls
}

func TestGoogleSecretsPreserveIdentityAndPagination(t *testing.T) {
	reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := secretPagesFixture(t, reader, []string{`{"secrets":[` + googleSecretItem("first-secret") + `],"nextPageToken":"next"}`, `{"secrets":[` + googleSecretItem("second-secret") + `]}`}, nil)
	base := reader.base
	reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "secretmanager.googleapis.com" && *calls == 1 && req.URL.Query().Get("pageToken") != "next" {
			t.Fatal("lost pagination")
		}
		return base.RoundTrip(req)
	})
	c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: runTestClock}
	got, err := c.readSecrets(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	if err != nil || len(got) != 2 || *calls != 2 {
		t.Fatal("incomplete secrets", err)
	}
	if got[0].Kind != observation.ResourceSecret || got[0].Name != "first-secret" || got[0].Location != "global" || got[0].ProviderID != "projects/example-project/secrets/first-secret" {
		t.Fatal("secret identity changed", got)
	}
}

func TestGoogleSecretsRejectIncompleteOrAmbiguousLists(t *testing.T) {
	item := googleSecretItem("first-secret")
	for _, test := range []struct {
		name     string
		pages    []string
		statuses []int
	}{
		{"denied", []string{`{"error":{"message":"sensitive text"}}`}, []int{403}},
		{"service off", []string{`{"error":{"message":"sensitive text","details":[{"reason":"SERVICE_DISABLED"}]}}`}, []int{403}},
		{"absent", []string{`{}`}, []int{404}},
		{"quota", []string{`{}`}, []int{429}},
		{"transient", []string{`{}`}, []int{503}},
		{"partial denied", []string{`{"secrets":[` + item + `],"nextPageToken":"next"}`, `{}`}, []int{200, 403}},
		{"cycle", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, nil},
		{"duplicate secret", []string{`{"secrets":[` + item + `],"nextPageToken":"next"}`, `{"secrets":[` + item + `]}`}, nil},
		{"partial warning", []string{`{"warning":{"code":"PARTIAL_SUCCESS"}}`}, nil},
		{"contradictory warning", []string{`{"secrets":[` + item + `],"warning":{"code":"NO_RESULTS_ON_PAGE"}}`}, nil},
		{"null", []string{`null`}, nil},
		{"null items", []string{`{"secrets":null}`}, nil},
		{"null entry", []string{`{"secrets":[null]}`}, nil},
		{"null token", []string{`{"nextPageToken":null}`}, nil},
		{"duplicate key", []string{`{"secrets":[],"secrets":[]}`}, nil},
		{"unknown", []string{`{"extra":true}`}, nil},
		{"missing name", []string{`{"secrets":[{}]}`}, nil},
		{"unknown item", []string{`{"secrets":[{"name":"projects/123456789/secrets/example-secret","labels":{}}]}`}, nil},
		{"duplicate item field", []string{`{"secrets":[{"name":"projects/123456789/secrets/example-secret","name":"projects/123456789/secrets/other-secret"}]}`}, nil},
		{"null name", []string{`{"secrets":[{"name":null}]}`}, nil},
		{"foreign project", []string{`{"secrets":[{"name":"projects/foreign-project/secrets/example-secret"}]}`}, nil},
		{"foreign number", []string{`{"secrets":[{"name":"projects/987654321/secrets/example-secret"}]}`}, nil},
		{"regional secret", []string{`{"secrets":[{"name":"projects/123456789/locations/us-central1/secrets/example-secret"}]}`}, nil},
		{"version instead of secret", []string{`{"secrets":[{"name":"projects/123456789/secrets/example-secret/versions/1"}]}`}, nil},
		{"equivalent duplicate", []string{`{"secrets":[` + item + `],"nextPageToken":"next"}`, `{"secrets":[` + strings.ReplaceAll(item, "123456789", "example-project") + `]}`}, nil},
		{"partial locations", []string{`{"unreachable":["us-central1"]}`}, nil},
		{"trailing", []string{`{} {}`}, nil},
		{"oversized", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := secretPagesFixture(t, reader, test.pages, test.statuses)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, err := reader.secrets(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") || *calls != len(test.pages) {
				t.Fatalf("invalid secret list accepted/retried: %v calls=%d", err, *calls)
			}
			if strings.Contains(err.Error(), secretManagerDisabled) != (test.name == "service off") {
				t.Fatalf("%s reported %v", test.name, err)
			}
		})
	}
}

func TestGoogleSecretsDeadlineAndIdentity(t *testing.T) {
	for _, mode := range []string{"identity", "number", "deadline", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			user := identityUserFixture
			if mode == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			reader, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base := reader.base
			calls := 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "secretmanager.googleapis.com" {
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
			start := time.Now()
			raw, err := c.googleSecrets(ctx, target)
			want := 0
			if mode == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want || time.Since(start) > time.Second {
				t.Fatal("deadline/identity did not stop secret observation", err, calls)
			}
		})
	}
}

func TestGoogleSecretsInstalled(t *testing.T) {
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
	raw, err := newGoogleIdentityReader(filename).secrets(ctx, target)
	var values []secretWire
	if err != nil || decodeStrictJSON(raw, &values) != nil || values == nil {
		t.Fatal("official secret compatibility failed")
	}
}

func TestGoogleSecretsHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Host != "secretmanager.googleapis.com" || req.URL.Query().Get("fields") != googleSecretsProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("bad secret HTTPS request")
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
				_, _ = io.WriteString(w, `{"secrets":[`+googleSecretItem("first-secret")+`]}`)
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
				if req.URL.Host == "secretmanager.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			reader.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := reader.secrets(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS secret read failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("redirect/interrupted secret evidence accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("secret HTTPS retry or cancellation lost")
			}
		})
	}
}

func TestGoogleSecretsCapabilityAndAggregateBound(t *testing.T) {
	query := "?pageSize=100&%24alt=json%3Benum-encoding%3Dint"
	for _, fault := range []string{"host", "path", "scheme", "project", "fields", "duplicate", "partial", "soft deleted", "filter", "token", "method", "body", "conditional", "invalid query"} {
		t.Run(fault, func(t *testing.T) {
			transport := &googleSecretsHTTP{target: googleIdentityTarget{Project: "example-project"}, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("capability dispatched"); return nil, nil })}
			req, _ := http.NewRequest("GET", "https://secretmanager.googleapis.com/v1/projects/example-project/secrets"+query, nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "path":
				req.URL.Path += "/foreign-secret"
			case "scheme":
				req.URL.Scheme = "http"
			case "project":
				req.URL.Path = strings.ReplaceAll(req.URL.Path, "example-project", "foreign-project")
			case "fields":
				req.URL.RawQuery += "&fields=name"
			case "duplicate":
				req.URL.RawQuery += "&pageSize=100"
			case "partial":
				req.URL.RawQuery += "&returnPartialSuccess=true"
			case "soft deleted":
				req.URL.RawQuery += "&softDeleted=true"
			case "filter":
				req.URL.RawQuery += "&prefix=example"
			case "token":
				req.URL.RawQuery += "&pageToken=unexpected"
			case "method":
				req.Method = "POST"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "invalid query":
				req.URL.RawQuery += "&x=%zz"
			}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe request accepted")
			}
		})
	}
	calls := 0
	transport := &googleSecretsHTTP{target: googleIdentityTarget{Project: "example-project"}, bytes: readStdoutLimit - 30, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, `{"nextPageToken":"next"}`, 200), nil
	})}
	req, _ := http.NewRequest("GET", "https://secretmanager.googleapis.com/v1/projects/example-project/secrets"+query, nil)
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	req.URL.RawQuery += "&pageToken=next"
	if response, err = transport.RoundTrip(req); err == nil || response != nil || calls != 2 {
		t.Fatal("aggregate bound reset")
	}
}

func TestGoogleSecretsNoFallback(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, sdk := googleSnapshotClientFixture(t, r)
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	secretPagesFixture(t, r, []string{`{"secrets":[` + googleSecretItem("ctrldb-test-run-secret") + `]}`, `{"error":{"message":"sensitive detail"}}`}, []int{200, 403})
	_, err := c.readSecrets(context.Background(), common)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.readSecrets(withFreshReads(context.Background()), common); err == nil {
		t.Fatal("denial accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "secrets list") {
		t.Fatal("native fallback")
	}
	// Without the official identity the read is refused; there is no legacy path.
	c.googleIdentity = nil
	if raw, err := c.readSecrets(withFreshReads(context.Background()), common); err == nil || len(raw) != 0 {
		t.Fatal("read without the official identity", err)
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "secrets list") {
		t.Fatal("legacy fallback")
	}
}

func TestGoogleSecretsCacheIsolationAndFailure(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "secretmanager.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive"}}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, `{"secrets":[`+googleSecretItem("example-secret")+`]}`, 200), nil
	})
	check := func(ctx context.Context, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.googleSecrets(ctx, common)
		if (err != nil) != wantError || calls != want || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
			t.Fatal("cache boundary", calls, want, err)
		}
		if err == nil && string(raw) != "["+googleSecretItem("example-secret")+"]" {
			t.Fatal("cached data mutated")
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, 1, false)
	raw[2] = 'x'
	check(ctx, 1, false)
	noteProviderMutation("lock")
	check(ctx, 1, false)
	noteProviderMutation("escrow")
	check(ctx, 2, false)
	check(withFreshReads(ctx), 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, 3, false)
	noteProviderMutation("project")
	check(ctx, 3, false)
	noteProviderMutation("escrow")
	check(ctx, 4, false)
	fail = true
	check(withFreshReads(ctx), 5, true)
	check(ctx, 6, true)
	fail = false
	check(ctx, 7, false)
	for _, field := range []string{"account", "project", "number"} {
		original := common
		switch field {
		case "account":
			common.account = "foreign@example.com"
		case "project":
			common.project = "foreign-project"
		case "number":
			common.projectNumber = "987654321"
		}
		check(ctx, 7, true)
		common = original
	}
}
func TestGoogleSecretsAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "zero timeout", "large timeout"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid admission dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			ctx := context.Background()
			switch fault {
			case "nil client":
				c = nil
			case "nil context":
				ctx = nil
			case "zero timeout":
				c.commandTimeout = 0
			case "large timeout":
				c.commandTimeout = readTimeout + time.Second
			}
			if raw, err := c.googleSecrets(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission")
			}
		})
	}
}

func TestGoogleSecretsEmptyPages(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := secretPagesFixture(t, r, []string{`{"nextPageToken":"next"}`, `{"secrets":[]}`}, nil)
	raw, err := r.secrets(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"})
	if err != nil || string(raw) != "[]" || *calls != 2 {
		t.Fatal("empty pagination lost", err)
	}
}
