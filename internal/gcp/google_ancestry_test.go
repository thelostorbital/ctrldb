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
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const googleAncestryFixture = `{"ancestor":[{"resourceId":{"id":"example-project","type":"project"}},{"resourceId":{"id":"123","type":"folder"}},{"resourceId":{"id":"456","type":"organization"}}]}`
const googleAncestryCanonical = `[{"id":"example-project","type":"project"},{"id":"123","type":"folder"},{"id":"456","type":"organization"}]`

func ancestryReaderFixture(t *testing.T, pages []string, codes []int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(req.URL.Path, ":getAncestry") {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		body, _ := io.ReadAll(req.Body)
		if req.Method != "POST" || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.Path != "/v1/projects/example-project:getAncestry" || string(body) != "{}\n" || len(req.URL.Query()) != 2 || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound ancestry read")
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
	return r, calls
}

func ancestryIdentity() googleIdentityTarget {
	return googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}
}

func TestGoogleAncestryExactKeys(t *testing.T) {
	for _, key := range []string{"ancestor", "resourceId", "id", "type"} {
		for _, mode := range []string{"alias", "mixed", "conflicting"} {
			t.Run(key+"/"+mode, func(t *testing.T) {
				alias := strings.ToUpper(key)
				needle := `"` + key + `":`
				replacement := `"` + alias + `":`
				if mode != "alias" {
					value := `null`
					if mode == "mixed" {
						switch key {
						case "ancestor":
							value = googleAncestryFixture[len(`{"ancestor":`) : len(googleAncestryFixture)-1]
						case "resourceId":
							value = `{"id":"example-project","type":"project"}`
						case "id":
							value = `"example-project"`
						case "type":
							value = `"project"`
						}
					}
					replacement = needle + value + `,` + replacement
				}
				raw := strings.Replace(googleAncestryFixture, needle, replacement, 1)
				r, calls := ancestryReaderFixture(t, []string{raw}, nil)
				c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				got, err := c.readProjectAncestry(context.Background(), common, "test")
				if err == nil || len(got) != 0 || *calls != 1 {
					t.Fatal("noncanonical ancestry key accepted", err)
				}
			})
		}
	}
}

func TestGoogleAncestryPreservesFullHierarchyAndCanonicalOrder(t *testing.T) {
	for _, raw := range []string{googleAncestryFixture, strings.Replace(googleAncestryFixture, "example-project", "123456789", 1), `{"ancestor":[{"resourceId":{"id":"example-project","type":"project"}}]}`} {
		t.Run("hierarchy", func(t *testing.T) {
			r, calls := ancestryReaderFixture(t, []string{raw}, nil)
			got, err := r.ancestry(context.Background(), ancestryIdentity())
			var wire struct {
				Ancestor []struct {
					Resource backupAuditAncestor `json:"resourceId"`
				} `json:"ancestor"`
			}
			_ = json.Unmarshal([]byte(raw), &wire)
			want := make([]backupAuditAncestor, 0)
			for _, a := range wire.Ancestor {
				want = append(want, a.Resource)
			}
			canonical, _ := json.Marshal(want)
			if err != nil || string(got) != string(canonical) || *calls != 1 {
				t.Fatal("ancestry mapping changed", err)
			}
		})
	}
}

func TestGoogleAncestryRejectsMissingPartialAndChangedIdentity(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `{"ancestor":[]}`, `{"ancestor":null}`, `{"ancestor":[null]}`, `{"ancestor":[{"resourceId":null}]}`, googleAncestryFixture + `{}`, strings.Replace(googleAncestryFixture, `"ancestor":`, `"Ancestor":`, 1), strings.Replace(googleAncestryFixture, `"id":"123"`, `"id":123`, 1), strings.Replace(googleAncestryFixture, `"resourceId":`, `"resourceId":{},"resourceId":`, 1), strings.Replace(googleAncestryFixture, "example-project", "foreign-project", 1), strings.Replace(googleAncestryFixture, "organization", "folder", 1), strings.Replace(googleAncestryFixture, "project", "organization", 1), `{"future":true,` + googleAncestryFixture[1:], strings.Repeat(" ", (256<<10)+1)} {
		t.Run("invalid", func(t *testing.T) {
			r, calls := ancestryReaderFixture(t, []string{raw}, nil)
			got, err := r.ancestry(context.Background(), ancestryIdentity())
			if err == nil || len(got) != 0 || *calls != 1 {
				t.Fatal("invalid ancestry accepted", err)
			}
		})
	}
	for _, code := range []int{302, 403, 404, 429, 503} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			r, calls := ancestryReaderFixture(t, []string{`{"error":{"message":"sensitive provider text"}}`}, []int{code})
			got, err := r.ancestry(context.Background(), ancestryIdentity())
			if err == nil || len(got) != 0 || *calls != 1 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("failed read retried or leaked")
			}
		})
	}
}

func TestGoogleAncestryIdentityFailsBeforeService(t *testing.T) {
	for _, fault := range []string{"account", "number", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			r, calls := ancestryReaderFixture(t, nil, nil)
			target := ancestryIdentity()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "account":
				target.Account = "foreign@example.com"
			case "number":
				target.ProjectNumber = "987654321"
			case "canceled":
				cancel()
			}
			if raw, err := r.ancestry(ctx, target); err == nil || len(raw) != 0 || *calls != 0 {
				t.Fatal("identity refusal dispatched")
			}
		})
	}
}

func TestGoogleAncestryReuseFreshnessAndMutation(t *testing.T) {
	r, calls := ancestryReaderFixture(t, []string{googleAncestryFixture, googleAncestryFixture, googleAncestryFixture, googleAncestryFixture}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, n int) {
		t.Helper()
		got, err := c.readProjectAncestry(ctx, common, "test")
		if err != nil || len(got) != 3 || got[0].ID != "example-project" || *calls != n {
			t.Fatal("wrong reusable observation", err, *calls, n)
		}
		got[0].ID = "mutated"
	}
	check(context.Background(), 1)
	check(context.Background(), 1)
	check(withFreshReads(context.Background()), 2)
	noteProviderMutation("iam")
	check(context.Background(), 3)
	now = now.Add(readDedupWindow)
	check(context.Background(), 4)
}

func TestGoogleAncestryCallerBracketsAndCanonicalAudit(t *testing.T) {
	for _, fault := range []string{"audit", "escrow", "drift", "read denied", "parent denied"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			pages := []string{googleAncestryFixture, googleAncestryFixture}
			codes := []int{200, 200}
			if fault == "drift" {
				pages[1] = strings.Replace(pages[1], `"456"`, `"789"`, 1)
			}
			if fault == "read denied" {
				codes[1] = 403
			}
			r, calls := ancestryReaderFixture(t, pages, codes)
			c.googleIdentity = r
			policy := backupAuditComplete
			if fault == "escrow" {
				policy = `{"bindings":[],"etag":"fictional-etag","version":3}`
			}
			view := projectPolicyAudit
			if fault == "escrow" {
				view = projectPolicyBindings
			}
			projectPolicyResponses(t, r, view, []string{policy}, nil)
			orgCode := 200
			if fault == "parent denied" {
				orgCode = 403
			}
			organizationPolicyResponses(t, r, view, []string{policy}, []int{orgCode})
			folderPolicyResponses(t, r, view, []string{policy}, nil)
			for _, key := range []string{"projects_get-iam-policy_example-project", "resource-manager_folders_get-iam-policy_123", "organizations_get-iam-policy_456"} {
				code := 0
				if fault == "parent denied" && strings.HasPrefix(key, "organizations") {
					code = 1
				}
				scriptResponse(t, sdk, key, policy, code)
			}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if fault == "escrow" {
				got, err := c.readEscrowInheritance(context.Background(), common)
				if err != nil || len(got.Ancestors) != 3 || *calls != 2 {
					t.Fatal("escrow ancestry bracket", err)
				}
			} else {
				got, err := c.readBackupAuditSnapshot(context.Background(), common)
				if fault == "audit" {
					ancestors, _ := parseBackupAncestry([]byte(googleAncestryCanonical), common)
					p, _ := parseBackupAuditPolicy([]byte(backupAuditComplete))
					raw, _ := json.Marshal(struct {
						Ancestors []backupAuditAncestor
						Policies  []backupAuditPolicy
					}{ancestors, []backupAuditPolicy{p, p, p}})
					if err != nil || got != backupHash(raw) || *calls != 2 {
						t.Fatal("audit canonical/bracket changed", err)
					}
				} else if err == nil || got != "" {
					t.Fatal("partial/drift evidence accepted")
				}
			}
			for _, line := range providerCommandLog(t, sdk) {
				if strings.Contains(line, "get-ancestors") || strings.Contains(line, "get-iam-policy") {
					t.Fatal("legacy ancestry fallback")
				}
			}
		})
	}
}

func TestGoogleAncestryHTTPSCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := ancestryReaderFixture(t, nil, nil)
			identity, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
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
				_, _ = io.WriteString(w, googleAncestryFixture)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, ":getAncestry") {
					return transport.RoundTrip(req)
				}
				return identity.base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := r.ancestry(ctx, ancestryIdentity())
			if (mode == "success" && (err != nil || len(raw) == 0)) || (mode != "success" && (err == nil || len(raw) != 0)) || calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS boundary failed", err)
			}
		})
	}
}

func TestGoogleAncestryTransportHasOnlyReadCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "project", "action", "query", "body", "oversize body"} {
		t.Run(fault, func(t *testing.T) {
			endpoint := "https://cloudresourcemanager.googleapis.com/v1/projects/example-project:getAncestry?alt=json&prettyPrint=false"
			method, body := "POST", "{}"
			switch fault {
			case "method":
				method = "DELETE"
			case "host":
				endpoint = strings.ReplaceAll(endpoint, "cloudresourcemanager.googleapis.com", "foreign.invalid")
			case "project":
				endpoint = strings.ReplaceAll(endpoint, "example-project", "foreign-project")
			case "action":
				endpoint = strings.ReplaceAll(endpoint, "getAncestry", "setIamPolicy")
			case "query":
				endpoint += "&fields=ancestor"
			case "body":
				body = `{"policy":{}}`
			case "oversize body":
				body = "{}" + strings.Repeat(" ", 20) + "{}"
			}
			tt := &googleAncestryHTTP{common: commandContext{project: "example-project", projectNumber: "123456789"}, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			req, _ := http.NewRequest(method, endpoint, strings.NewReader(body))
			if _, err := tt.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleAncestryInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit live target not configured")
	}
	target := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if target.ProjectNumber == "" {
		t.Fatal("explicit numeric identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	var prior string
	for range 2 {
		raw, err := r.ancestry(ctx, target)
		if err != nil {
			t.Fatal("live ancestry read failed", err)
		}
		if _, err := parseBackupAncestry(raw, commandContext{project: target.Project, projectNumber: target.ProjectNumber}); err != nil {
			t.Fatal("live ancestry invalid")
		}
		if prior != "" && prior != string(raw) {
			t.Fatal("live ancestry changed")
		}
		prior = string(raw)
	}
}
