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
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const nativeSecretPolicyFixture = `{"version":3,"bindings":[{"role":"roles/secretmanager.secretAccessor","members":["serviceAccount:writer@example-project.iam.gserviceaccount.com"]}],"etag":"+/8="}`

func TestGoogleEscrowSecretPolicySDKCompatibility(t *testing.T) {
	// Expected bytes were captured from SDK586 Secret Manager Policy decoding
	// and resource_printer.Print with fictional inputs, independently of Go.
	raw, err := os.ReadFile("testdata/escrow_secret_policy_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Input, Output string }
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 6 {
		t.Fatal("invalid SDK fixture")
	}
	for _, tc := range cases {
		got, err := googleEscrowSecretPolicyJSON([]byte(tc.Input))
		if err != nil || string(got) != tc.Output {
			t.Fatal("SDK representation differs", err)
		}
	}
	padding := escrowSecretPolicyLimit - len(cases[0].Output)
	for _, extra := range []int{0, 1} {
		input := strings.Replace(cases[0].Input, "user:example", "user:"+strings.Repeat("x", padding+extra)+"example", 1)
		got, err := googleEscrowSecretPolicyJSON([]byte(input))
		if extra == 0 && (err != nil || len(got) != escrowSecretPolicyLimit) {
			t.Fatal("exact output bound rejected", err)
		}
		if extra == 1 && (err == nil || len(got) != 0) {
			t.Fatal("oversized printed policy accepted")
		}
	}
	role, writer := "projects/example-project/roles/ctrldbWriter", "writer@example-project.iam.gserviceaccount.com"
	for _, version := range []int{1, 3} {
		wire := escrowPolicyFixture(role, writer)
		wire["etag"], wire["version"] = "+/8=", version
		got, err := googleEscrowSecretPolicyJSON(escrowTestJSON(t, wire))
		if err != nil {
			t.Fatal(err)
		}
		wire["etag"] = "-_8="
		want, err := parseEscrowPolicy(escrowTestJSON(t, wire), role, writer)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := parseEscrowPolicy(got, role, writer)
		if err != nil || digest != want {
			t.Fatal("canonical escrow policy changed", err)
		}
	}
	for _, input := range []string{
		strings.Replace(nativeSecretPolicyFixture, `"version":3,`, ``, 1),
		strings.Replace(nativeSecretPolicyFixture, `"version":3`, `"version":0`, 1),
		strings.Replace(nativeSecretPolicyFixture, `"version":3`, `"version":null`, 1),
		strings.Replace(nativeSecretPolicyFixture, `"bindings":`, `"auditConfigs":[],"bindings":`, 1),
		strings.Replace(nativeSecretPolicyFixture, `"members":[`, `"members":["serviceAccount:writer@example-project.iam.gserviceaccount.com",`, 1),
	} {
		if got, err := googleEscrowSecretPolicyJSON([]byte(input)); err == nil || len(got) != 0 {
			t.Fatal("ambiguous policy accepted")
		}
	}
	// A new secret's policy before its first grant: etag only, as the service
	// returns it. The escrow grant's prior-policy read depends on this.
	for _, input := range []string{`{"etag":"ACAB"}`, `{"etag":"ACAB","version":1}`} {
		got, err := googleEscrowSecretPolicyJSON([]byte(input))
		if err != nil {
			t.Fatal("unbound policy rejected", input, err)
		}
		if empty, err := parseEmptySecretPolicy(got); err != nil || empty.Etag != "ACAB" {
			t.Fatal("unbound policy changed", string(got), err)
		}
	}
	for _, input := range []string{`{"etag":"ACAB","version":2}`, `{"etag":"ACAB","bindings":[]}`, `{"etag":""}`, `{"version":1}`} {
		if got, err := googleEscrowSecretPolicyJSON([]byte(input)); err == nil || len(got) != 0 {
			t.Fatal("malformed unbound policy accepted", input)
		}
	}
}

func TestGoogleEscrowSecretPolicyAdapter(t *testing.T) {
	for _, fault := range []string{"none", "denied", "absent", "quota", "transient", "redirect", "malformed", "null", "trailing", "duplicate", "alias", "nested alias", "condition", "null members", "empty member", "invalid etag", "surrogate", "invalid UTF8", "oversized", "canceled", "deadline", "identity", "project number"} {
		t.Run(fault, func(t *testing.T) {
			user, project := identityUserFixture, identityProjectFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@example.com", "foreign@example.com")
			}
			if fault == "project number" {
				project = strings.ReplaceAll(project, "123456789", "987654321")
			}
			r, _ := identityReaderFixture(t, user, project, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "secretmanager.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				q := req.URL.Query()
				if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/secrets/ctrldb-example:getIamPolicy" || len(q) != 2 || q.Get("options.requestedPolicyVersion") != "3" || q.Get("$alt") != "json;enum-encoding=int" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("read scope or identity changed")
				}
				raw, status := nativeSecretPolicyFixture, 200
				switch fault {
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "transient":
					status = 503
				case "redirect":
					status = 302
				case "malformed":
					raw = `{`
				case "null":
					raw = `null`
				case "trailing":
					raw += ` {}`
				case "duplicate":
					raw = strings.Replace(raw, `"etag":`, `"etag":"AQIDBA==","etag":`, 1)
				case "alias":
					raw = strings.Replace(raw, `"etag":`, `"ETAG":`, 1)
				case "nested alias":
					raw = strings.Replace(raw, `"role":`, `"ROLE":`, 1)
				case "condition":
					raw = strings.Replace(raw, `"role":`, `"condition":{"expression":"true"},"role":`, 1)
				case "null members":
					raw = strings.Replace(raw, `["serviceAccount:writer@example-project.iam.gserviceaccount.com"]`, `null`, 1)
				case "empty member":
					raw = strings.Replace(raw, `serviceAccount:writer@example-project.iam.gserviceaccount.com`, ``, 1)
				case "invalid etag":
					raw = strings.Replace(raw, `+/8=`, `invalid!`, 1)
				case "surrogate":
					raw = strings.Replace(raw, `roles/secretmanager.secretAccessor`, `\ud800`, 1)
				case "invalid UTF8":
					raw = strings.Replace(raw, `roles/secretmanager.secretAccessor`, string([]byte{255}), 1)
				case "oversized":
					raw = strings.Repeat(" ", escrowSecretPolicyLimit+1)
				case "canceled":
					cancel()
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if status != 200 {
					raw = `{"error":{"message":"sensitive provider detail"}}`
				}
				res := inheritedRoleHTTPResponse(req, raw, status)
				if status == 302 {
					res.Header.Set("Location", "https://foreign.invalid/")
				}
				return res, nil
			})
			target := googleEscrowSecretPolicyTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
			raw, err := r.escrowSecretPolicy(ctx, target)
			wantCalls := 1
			if fault == "identity" || fault == "project number" {
				wantCalls = 0
			}
			if calls != wantCalls || (err == nil) != (fault == "none") {
				t.Fatal("dispatch or rejection mismatch", calls, err)
			}
			if err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("failed read leaked evidence")
			}
			if err == nil && !strings.Contains(string(raw), `"etag": "-_8="`) {
				t.Fatal("SDK bytes-field representation changed")
			}
		})
	}
}

func TestGoogleEscrowSecretPolicyReuse(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "secretmanager.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, nativeSecretPolicyFixture, 200), nil
	})
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.readEscrowSecretPolicy(ctx, common, "ctrldb-example")
		if calls != want || (err != nil) != wantError || (err != nil && len(raw) != 0) || (err == nil && !strings.Contains(string(raw), `"etag": "-_8="`)) {
			t.Fatal("cache boundary", calls, err)
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, 1, false)
	raw[0] = 'x'
	check(ctx, 1, false)
	noteProviderMutation("lock")
	check(ctx, 1, false)
	noteProviderMutation("storage")
	check(ctx, 2, false)
	check(withFreshReads(ctx), 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, 4, false)
	fail = true
	check(withFreshReads(ctx), 5, true)
	check(ctx, 6, true)
	fail = false
	check(ctx, 7, false)
	common.projectNumber = "987654321"
	check(ctx, 7, true)
}

func TestGoogleEscrowSecretPolicyRequestBoundary(t *testing.T) {
	for _, fault := range []string{"none", "host", "host override", "scheme", "path", "method", "body", "query", "duplicate", "fields", "version", "conditional", "range", "override", "fragment", "user", "invalid query"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			tr := &googleEscrowSecretPolicyHTTP{target: googleEscrowSecretPolicyTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, nativeSecretPolicyFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://secretmanager.googleapis.com/v1/projects/example-project/secrets/ctrldb-example:getIamPolicy?%24alt=json%3Benum-encoding%3Dint&options.requestedPolicyVersion=3", nil)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "host":
				req.URL.Host = "foreign.invalid"
			case "host override":
				req.Host = "foreign.invalid"
			case "scheme":
				req.URL.Scheme = "http"
			case "path":
				req.URL.Path += "/foreign"
			case "method":
				req.Method = "POST"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "query":
				req.URL.RawQuery = ""
			case "duplicate":
				req.URL.RawQuery += "&options.requestedPolicyVersion=3"
			case "fields":
				req.URL.RawQuery += "&fields=etag"
			case "version":
				req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "Version=3", "Version=1", 1)
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "fragment":
				req.URL.Fragment = "foreign"
			case "user":
				req.URL.User = url.User("foreign")
			case "invalid query":
				req.URL.RawQuery += "&bad=%zz"
			}
			res, err := tr.RoundTrip(req)
			if res != nil && res.Body != nil {
				_ = res.Body.Close()
			}
			if fault != "none" {
				if err == nil || calls != 0 {
					t.Fatal("unsafe request dispatched", calls, err)
				}
				return
			}
			if err != nil || calls != 1 {
				t.Fatal("valid request rejected", err)
			}
			if _, err := tr.RoundTrip(req); err == nil || calls != 1 {
				t.Fatal("request replayed")
			}
		})
	}
}

func TestGoogleEscrowSecretPolicyAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "zero timeout", "large timeout", "account", "project", "number", "secret"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid input dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			name := "ctrldb-example"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "nil client":
				c = nil
			case "nil context":
				ctx = nil
			case "canceled":
				cancel()
			case "zero timeout":
				c.commandTimeout = 0
			case "large timeout":
				c.commandTimeout = readTimeout + time.Second
			case "account":
				common.account = "invalid"
			case "project":
				common.project = "../foreign"
			case "number":
				common.projectNumber = "foreign"
			case "secret":
				name = "../foreign"
			}
			if raw, err := c.readEscrowSecretPolicy(ctx, common, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid input accepted")
			}
		})
	}
}

func TestGoogleEscrowSecretPolicyHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline", "cancel body"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Method != "GET" || req.Host != "secretmanager.googleapis.com" || req.URL.Path != "/v1/projects/example-project/secrets/ctrldb-example:getIamPolicy" || len(req.URL.Query()) != 2 || req.URL.Query().Get("options.requestedPolicyVersion") != "3" || req.URL.Query().Get("$alt") != "json;enum-encoding=int" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("HTTPS scope changed")
					w.WriteHeader(400)
					return
				}
				switch mode {
				case "redirect":
					w.Header().Set("Location", "https://foreign.invalid/sensitive")
					w.WriteHeader(302)
				case "deadline":
					<-req.Context().Done()
				case "cancel body":
					_, _ = io.WriteString(w, `{"bindings":[`)
					w.(http.Flusher).Flush()
					cancel()
					<-req.Context().Done()
				default:
					_, _ = io.WriteString(w, nativeSecretPolicyFixture)
				}
			}))
			defer server.Close()
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "secretmanager.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			target := googleEscrowSecretPolicyTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
			raw, err := r.escrowSecretPolicy(ctx, target)
			if calls.Load() != 1 || (err == nil) != (mode == "success") || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
				t.Fatal("HTTPS result, redirect or cancellation changed", err, calls.Load())
			}
			if err == nil && !strings.Contains(string(raw), `"etag": "-_8="`) {
				t.Fatal("HTTPS response lost canonical etag")
			}
		})
	}
}

func TestCanonicalSecretPolicyEtagAcceptsBothAlphabets(t *testing.T) {
	for _, input := range []string{"BwZiNG8/eXQ=", "BwZiNG8_eXQ="} {
		if got, ok := canonicalSecretPolicyEtag(input); !ok || got != "BwZiNG8_eXQ=" {
			t.Fatal("etag alphabet not canonical", input, got)
		}
	}
	for _, input := range []string{"", "not base64!", "===="} {
		if _, ok := canonicalSecretPolicyEtag(input); ok {
			t.Fatal("invalid etag accepted", input)
		}
	}
}
