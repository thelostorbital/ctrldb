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
)

func inheritedRoleTarget(name, org string) googleInheritedRoleTarget {
	return googleInheritedRoleTarget{googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, name, org}
}

func inheritedRoleClient(t *testing.T, service http.RoundTripper) *ReadClient {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "iam.googleapis.com" {
			return service.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	return &ReadClient{googleIdentity: r, boundary: &processBoundary{}, commandTimeout: time.Second, clock: runTestClock}
}

func inheritedRoleHTTPResponse(req *http.Request, raw string, code int) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}
}

func TestGoogleInheritedRoleScopesAndCanonicalMapping(t *testing.T) {
	for _, target := range []googleInheritedRoleTarget{inheritedRoleTarget("roles/owner", ""), inheritedRoleTarget("projects/example-project/roles/custom", ""), inheritedRoleTarget("organizations/123456789/roles/custom", "123456789")} {
		t.Run(target.Name, func(t *testing.T) {
			raw := strings.ReplaceAll(string(inheritedRoleFixture(t, []string{"synthetic.resource.read", "secretmanager.versions.access"})), "roles/owner", target.Name)
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != "GET" || req.URL.Path != "/v1/"+target.Name || req.URL.Query().Get("fields") != "" || len(req.URL.Query()) != 2 || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unbound role GET")
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			}))
			got, err := c.readInheritedRole(context.Background(), commandContext{account: target.Identity.Account, project: target.Identity.Project, projectNumber: target.Identity.ProjectNumber}, target.Name, target.Organization)
			want, _ := parseInheritedRole([]byte(raw), target.Name)
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(want)
			if err != nil || string(a) != string(b) || calls != 1 {
				t.Fatal("role mapping changed", err)
			}
		})
	}
}

func TestGoogleInheritedRoleRejectsIncompleteEvidenceAndRetries(t *testing.T) {
	good := string(inheritedRoleFixture(t, []string{"secretmanager.versions.access"}))
	for _, raw := range []string{`{}`, `null`, good + `{}`, strings.Replace(good, `"etag":"c3ludGhldGlj"`, `"etag":null`, 1), strings.Replace(good, `"name":`, `"Name":`, 1), strings.Replace(good, `"name":`, `"name":"roles/owner","name":`, 1), strings.Replace(good, `"stage":"GA"`, `"stage":"DISABLED"`, 1), strings.Replace(good, "roles/owner", "roles/viewer", 1), `{"deleted":true,` + good[1:], `{"future":true,` + good[1:], strings.Replace(good, `["secretmanager.versions.access"]`, `["secretmanager.versions.access","secretmanager.versions.access"]`, 1), strings.Repeat(" ", (2<<20)+1)} {
		t.Run("invalid", func(t *testing.T) {
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			}))
			got, err := c.googleIdentity.inheritedRole(context.Background(), inheritedRoleTarget("roles/owner", ""))
			if err == nil || len(got) != 0 || calls != 1 {
				t.Fatal("unsafe role accepted", err)
			}
		})
	}
	for _, code := range []int{302, 403, 404, 429, 503} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive provider text"}}`, code), nil
			}))
			got, err := c.googleIdentity.inheritedRole(context.Background(), inheritedRoleTarget("roles/owner", ""))
			if err == nil || len(got) != 0 || calls != 1 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("failed read retried or leaked")
			}
		})
	}
}

func TestGoogleInheritedRoleRejectsScopeAndIdentityBeforeService(t *testing.T) {
	for _, fault := range []string{"foreign project", "foreign org", "missing org", "invalid name", "principal", "number", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c := inheritedRoleClient(t, identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe target dispatched"); return nil, nil }))
			target := inheritedRoleTarget("roles/owner", "")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "foreign project":
				target.Name = "projects/foreign-project/roles/custom"
			case "foreign org":
				target.Name = "organizations/987654321/roles/custom"
				target.Organization = "123456789"
			case "missing org":
				target.Name = "organizations/123456789/roles/custom"
			case "invalid name":
				target.Name = "roles/owner/extra"
			case "principal":
				target.Identity.Account = "other@example.com"
			case "number":
				target.Identity.ProjectNumber = "987654321"
			case "canceled":
				cancel()
			}
			if raw, err := c.googleIdentity.inheritedRole(ctx, target); err == nil || len(raw) != 0 {
				t.Fatal("unsafe target accepted")
			}
		})
	}
}

func TestGoogleInheritedRoleReuseAndFreshReads(t *testing.T) {
	raw := string(inheritedRoleFixture(t, []string{"secretmanager.versions.access"}))
	calls := 0
	c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, raw, 200), nil
	}))
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, n int) {
		t.Helper()
		got, err := c.readInheritedRole(ctx, common, "roles/owner", "")
		if err != nil || got.Name != "roles/owner" || calls != n {
			t.Fatal("incorrect reuse", err, calls, n)
		}
		got.Permissions[0] = "modified"
	}
	check(context.Background(), 1)
	check(context.Background(), 1)
	check(withFreshReads(context.Background()), 2)
	noteProviderMutation("iam")
	check(context.Background(), 3)
	noteProviderMutation("escrow")
	check(context.Background(), 4)
}

func TestGoogleInheritedRoleWorkersJoinAndDiscardPartial(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failed"}[fail], func(t *testing.T) {
			raw := string(inheritedRoleFixture(t, []string{"secretmanager.versions.access"}))
			var active atomic.Int32
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				active.Add(1)
				defer active.Add(-1)
				name := strings.TrimPrefix(req.URL.Path, "/v1/")
				code := 200
				if fail && name == "roles/editor" {
					code = 503
				}
				return inheritedRoleHTTPResponse(req, strings.ReplaceAll(raw, "roles/owner", name), code), nil
			}))
			names := []string{"roles/editor", "roles/owner", "roles/viewer"}
			got, err := c.readEscrowInheritedRoles(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, names, "")
			if active.Load() != 0 || (fail && (err == nil || got != nil)) || (!fail && (err != nil || len(got) != 3)) {
				t.Fatal("partial result or worker escaped", err)
			}
			if !fail {
				for i, row := range got {
					if row.Name != names[i] {
						t.Fatal("order changed")
					}
				}
			}
		})
	}
}

func TestGoogleInheritedRoleHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			raw := string(inheritedRoleFixture(t, []string{"secretmanager.versions.access"}))
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, req.Body)
				if mode == "redirect" {
					w.Header().Set("Location", "https://other.invalid/private")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, raw)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			c := inheritedRoleClient(t, transport)
			c.googleIdentity.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			got, err := c.googleIdentity.inheritedRole(ctx, inheritedRoleTarget("roles/owner", ""))
			if (mode == "success" && (err != nil || len(got) == 0)) || (mode != "success" && (err == nil || len(got) != 0)) || calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS boundary failed", err)
			}
		})
	}
}

func TestGoogleInheritedRoleInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit compatibility target not configured")
	}
	target := googleInheritedRoleTarget{Identity: googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}, Name: "roles/owner"}
	if target.Identity.ProjectNumber == "" || !target.valid() {
		t.Fatal("explicit identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	raw, err := newGoogleIdentityReader(filename).inheritedRole(ctx, target)
	if err != nil {
		t.Fatal("live role read failed", err)
	}
	role, err := parseInheritedRole(raw, target.Name)
	if err != nil || len(role.Permissions) == 0 {
		t.Fatal("live role incomplete")
	}
}
