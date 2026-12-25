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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func organizationPolicyResponses(t *testing.T, r *googleIdentityReader, view projectPolicyView, pages []string, codes []int) *int {
	t.Helper()
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(req.URL.Path, "/v1/organizations/") || !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		body, _ := io.ReadAll(req.Body)
		var input googleProjectPolicyRequest
		if req.Method != "POST" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.Path != "/v1/organizations/456:getIamPolicy" || req.URL.Query().Get("fields") != string(view) || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || decodeVersionJSON(body, &input) != nil || input.Options.Version != 3 {
			t.Fatal("unbound organization policy read")
		}
		if i >= len(pages) {
			t.Fatal("unexpected retry")
		}
		code := 200
		if i < len(codes) {
			code = codes[i]
		}
		return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(pages[i])), Request: req}, nil
	})
	return calls
}

func TestGoogleOrganizationPolicyPreservesProjectedEvidence(t *testing.T) {
	for _, tc := range []struct {
		view projectPolicyView
		raw  string
	}{
		{projectPolicyAudit, backupAuditComplete}, {projectPolicyAudit, backupAuditEmpty},
		{projectPolicyBindings, googleConditionalPolicy}, {projectPolicyBindings, `{"etag":"AQAB","version":1,"bindings":[{"role":"roles/viewer","members":["user:reader@example.invalid"]}]}`},
		{projectPolicyBindings, `{"etag":"AQAB","version":1}`},
	} {
		t.Run(string(tc.view), func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := organizationPolicyResponses(t, r, tc.view, []string{tc.raw}, nil)
			got, err := r.organizationPolicy(context.Background(), googleOrganizationPolicyTarget{ancestryIdentity(), "456", tc.view})
			if err != nil || string(got) != tc.raw || *calls != 1 {
				t.Fatal("projected evidence changed", err)
			}
		})
	}
}

func TestGoogleOrganizationPolicyRejectsIncompleteAndDowngradedResponses(t *testing.T) {
	for _, view := range []projectPolicyView{projectPolicyAudit, projectPolicyBindings} {
		good := backupAuditComplete
		if view == projectPolicyBindings {
			good = googleConditionalPolicy
		}
		bad := []string{`{}`, `null`, good + `{}`, strings.Replace(good, `"etag":`, `"Etag":`, 1), strings.Replace(good, `"etag":`, `"etag":"duplicate","etag":`, 1), `{"future":true,` + good[1:], strings.Repeat(" ", (256<<10)+1)}
		if view == projectPolicyBindings {
			bad = append(bad, strings.Replace(good, `"version":3`, `"version":1`, 1), strings.Replace(good, `"version":3`, `"version":2`, 1), strings.Replace(good, `"bindings":`, `"bindings":null,"unused":`, 1), strings.Replace(good, `"members":["user:reader@example.invalid"]`, `"members":[]`, 1))
		} else {
			bad = append(bad, strings.Replace(good, "ADMIN_READ", "FUTURE", 1), `{"etag":"AQAB","auditConfigs":null}`)
		}
		for _, raw := range bad {
			t.Run(string(view)+"/invalid", func(t *testing.T) {
				r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				calls := organizationPolicyResponses(t, r, view, []string{raw}, nil)
				got, err := r.organizationPolicy(context.Background(), googleOrganizationPolicyTarget{ancestryIdentity(), "456", view})
				if err == nil || len(got) != 0 || *calls != 1 {
					t.Fatal("partial/downgraded policy accepted", err)
				}
			})
		}
		for _, code := range []int{302, 401, 403, 404, 429, 503} {
			t.Run(string(view)+"/"+http.StatusText(code), func(t *testing.T) {
				r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				calls := organizationPolicyResponses(t, r, view, []string{`{"error":{"message":"sensitive provider text"}}`}, []int{code})
				got, err := r.organizationPolicy(context.Background(), googleOrganizationPolicyTarget{ancestryIdentity(), "456", view})
				if err == nil || len(got) != 0 || *calls != 1 || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("policy failure retried or leaked")
				}
			})
		}
	}
}

func TestGoogleOrganizationPolicyIdentityAndViewFailBeforeDispatch(t *testing.T) {
	for _, fault := range []string{"account", "number", "view", "organization", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			calls := organizationPolicyResponses(t, r, projectPolicyAudit, nil, nil)
			target := googleOrganizationPolicyTarget{ancestryIdentity(), "456", projectPolicyAudit}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "account":
				target.Identity.Account = "foreign@example.com"
			case "number":
				target.Identity.ProjectNumber = "987654321"
			case "organization":
				target.Organization = "organizations/456"
			case "view":
				target.View = "bindings"
			case "canceled":
				cancel()
			}
			if got, err := r.organizationPolicy(ctx, target); err == nil || len(got) != 0 || *calls != 0 {
				t.Fatal("unbound target dispatched")
			}
		})
	}
}

func TestGoogleOrganizationPolicyCacheKeepsViewsAndInvalidationSeparate(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	counts := map[projectPolicyView]int{}
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(req.URL.Path, "/v1/organizations/") || !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
			return base.RoundTrip(req)
		}
		view := projectPolicyView(req.URL.Query().Get("fields"))
		counts[view]++
		raw := backupAuditComplete
		if view == projectPolicyBindings {
			raw = googleConditionalPolicy
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	now := runTestClock()
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, v projectPolicyView, n int) {
		t.Helper()
		raw, err := c.readOrganizationPolicy(ctx, common, "456", v)
		if err != nil || v.validate(raw) != nil || counts[v] != n {
			t.Fatal("wrong policy reuse", err, counts[v], n)
		}
		raw[0] = '!'
	}
	check(context.Background(), projectPolicyAudit, 1)
	check(context.Background(), projectPolicyAudit, 1)
	if _, err := c.readOrganizationPolicy(context.Background(), common, "789", projectPolicyAudit); err != nil || counts[projectPolicyAudit] != 2 {
		t.Fatal("organization cache identity lost", err)
	}
	check(context.Background(), projectPolicyAudit, 2)
	check(context.Background(), projectPolicyBindings, 1)
	check(withFreshReads(context.Background()), projectPolicyBindings, 2)
	noteProviderMutation("iam")
	check(context.Background(), projectPolicyAudit, 3)
	noteProviderMutation("identity")
	check(context.Background(), projectPolicyBindings, 3)
	noteProviderMutation("network")
	check(context.Background(), projectPolicyBindings, 4)
	noteProviderMutation("lock")
	check(context.Background(), projectPolicyBindings, 4)
	now = now.Add(readDedupWindow)
	check(context.Background(), projectPolicyBindings, 5)
}

func TestGoogleOrganizationPolicyHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, req.Body)
				if mode == "redirect" {
					w.Header().Set("Location", "https://foreign.invalid/private")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, googleConditionalPolicy)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasPrefix(req.URL.Path, "/v1/organizations/") && strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := r.organizationPolicy(ctx, googleOrganizationPolicyTarget{ancestryIdentity(), "456", projectPolicyBindings})
			if (mode == "success" && (err != nil || len(raw) == 0)) || (mode != "success" && (err == nil || len(raw) != 0)) || calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS boundary failed", err)
			}
		})
	}
}

func TestGoogleOrganizationPolicyTransportRejectsWriteAndVersionDowngrade(t *testing.T) {
	for _, fault := range []string{"method", "host", "project", "organization", "action", "projection", "query", "missing options", "version", "body", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			endpoint := "https://cloudresourcemanager.googleapis.com/v1/organizations/456:getIamPolicy?alt=json&prettyPrint=false&fields=" + url.QueryEscape(string(projectPolicyBindings))
			method, body := "POST", `{"options":{"requestedPolicyVersion":3}}`
			switch fault {
			case "method":
				method = "PUT"
			case "host":
				endpoint = strings.ReplaceAll(endpoint, "cloudresourcemanager.googleapis.com", "foreign.invalid")
			case "project":
				endpoint = strings.ReplaceAll(endpoint, "organizations/456", "projects/example-project")
			case "organization":
				endpoint = strings.ReplaceAll(endpoint, "organizations/456", "organizations/789")
			case "action":
				endpoint = strings.ReplaceAll(endpoint, "getIamPolicy", "setIamPolicy")
			case "projection":
				endpoint = strings.ReplaceAll(endpoint, url.QueryEscape(string(projectPolicyBindings)), "bindings")
			case "query":
				endpoint += "&fields=bindings"
			case "missing options":
				body = `{}`
			case "version":
				body = strings.ReplaceAll(body, "3", "1")
			case "body":
				body = `{"policy":{},"options":{"requestedPolicyVersion":3}}`
			case "duplicate":
				body = `{"options":{"requestedPolicyVersion":3,"requestedPolicyVersion":3}}`
			}
			tt := &googleOrganizationPolicyHTTP{organization: "456", view: projectPolicyBindings, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unsafe policy request dispatched")
				return nil, nil
			})}
			req, _ := http.NewRequest(method, endpoint, strings.NewReader(body))
			if _, err := tt.RoundTrip(req); err == nil {
				t.Fatal("unsafe policy capability accepted")
			}
		})
	}
}

func TestGoogleOrganizationPolicyInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit live target not configured")
	}
	identity := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if identity.ProjectNumber == "" {
		t.Fatal("explicit numeric identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	common := commandContext{account: identity.Account, project: identity.Project, projectNumber: identity.ProjectNumber}
	beforeRaw, err := r.ancestry(ctx, identity)
	if err != nil {
		t.Fatal("live ancestry failed")
	}
	before, err := parseBackupAncestry(beforeRaw, common)
	if err != nil {
		t.Fatal("live ancestry invalid")
	}
	organization := ""
	for _, a := range before {
		if a.Type == "organization" {
			organization = a.ID
		}
	}
	if organization == "" {
		t.Fatal("explicit target has no organization ancestor")
	}
	for _, view := range []projectPolicyView{projectPolicyAudit, projectPolicyBindings} {
		raw, err := r.organizationPolicy(ctx, googleOrganizationPolicyTarget{identity, organization, view})
		if err != nil || view.validate(raw) != nil {
			t.Fatal("live projected organization policy read failed")
		}
	}
	afterRaw, err := r.ancestry(ctx, identity)
	if err != nil {
		t.Fatal("live ancestry readback failed")
	}
	after, err := parseBackupAncestry(afterRaw, common)
	if err != nil || !slices.Equal(before, after) {
		t.Fatal("live ancestry changed")
	}
}

func TestGoogleOrganizationPolicyConditionalInheritanceCanonical(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	ancestryCalls, policyCalls := 0, 0
	empty := `{"bindings":[],"etag":"fictional-etag","version":3}`
	roleRaw := strings.ReplaceAll(string(inheritedRoleFixture(t, []string{"secretmanager.versions.access"})), "roles/owner", "roles/viewer")
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		var raw string
		switch {
		case strings.HasSuffix(req.URL.Path, ":getAncestry"):
			ancestryCalls++
			raw = `{"ancestor":[{"resourceId":{"id":"example-project","type":"project"}},{"resourceId":{"id":"456","type":"organization"}}]}`
		case req.URL.Path == "/v1/projects/example-project:getIamPolicy":
			raw = empty
		case req.URL.Path == "/v1/organizations/456:getIamPolicy":
			policyCalls++
			raw = googleConditionalPolicy
		case req.URL.Host == "iam.googleapis.com":
			raw = roleRaw
		default:
			return base.RoundTrip(req)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	c := &ReadClient{googleIdentity: r, boundary: &processBoundary{}, commandTimeout: time.Second, clock: runTestClock}
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	got, err := c.readEscrowInheritance(context.Background(), common)
	policy, _ := iamParsePolicy([]byte(googleConditionalPolicy))
	canonical, _ := json.Marshal(policy)
	if err != nil || len(got.PolicySHA256) != 2 || got.PolicySHA256[1] != backupHash(canonical) || len(got.readerGrants) != 1 || !got.readerGrants[0].Conditional || ancestryCalls != 2 || policyCalls != 1 {
		t.Fatal("organization conditional inheritance changed", err)
	}
}
