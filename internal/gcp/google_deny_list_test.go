// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleDenyListPreservesEnvelopeAndAbsence(t *testing.T) {
	parent := denyPolicyListParent("123456789")
	for _, tc := range []struct {
		name, raw string
		ok        bool
	}{
		{"omitted", `{}`, true},
		{"empty", `{"policies":[]}`, true},
		{"metadata", `{"policies":[{"name":"` + parent + `/other-policy","uid":"fictional-uid","kind":"DenyPolicy","annotations":{"purpose":"test"},"createTime":"2026-01-01T00:00:00Z"}]}`, true},
		{"existing", `{"policies":[{"name":"` + parent + `/wanted-policy"}]}`, false},
		{"partial", `{"policies":[],"nextPageToken":"next"}`, false},
		{"null collection", `{"policies":null}`, false},
		{"duplicate", `{"policies":[],"policies":[]}`, false},
		{"unknown", `{"policies":[],"unknown":true}`, false},
		{"unknown row", `{"policies":[{"name":"` + parent + `/other-policy","unknown":true}]}`, false},
		{"null", `null`, false},
		{"array", `[]`, false},
		{"trailing", `{} {}`, false},
		{"wrong parent", `{"policies":[{"name":"policies/foreign/denypolicies/other-policy"}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.Method != "GET" || req.URL.EscapedPath() != "/v2/"+strings.ReplaceAll(parent, "%", "%25") || req.Header.Get("X-Goog-User-Project") != "example-project" || len(req.URL.Query()) != 2 {
					t.Fatal("unbound or repeated list")
				}
				return inheritedRoleHTTPResponse(req, tc.raw, 200), nil
			}))
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			raw, err := c.readDenyPolicyList(context.Background(), common)
			if err == nil && string(raw) != tc.raw {
				t.Fatal("raw envelope changed")
			}
			accepted := err == nil && backupDenyPolicyAbsent(raw, common.projectNumber, "wanted-policy") == nil
			if accepted != tc.ok || calls != 1 {
				t.Fatal("absence admission changed", err)
			}
		})
	}
}

func TestGoogleDenyListFailureAndCancellation(t *testing.T) {
	for _, fault := range []string{"forbidden", "absent", "quota", "transient", "redirect", "oversize", "deadline", "canceled", "principal", "number", "invalid policy"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 {
					t.Fatal("list retried")
				}
				code, raw := 403, `{"error":{"message":"sensitive provider detail"}}`
				switch fault {
				case "absent":
					code = 404
				case "quota":
					code = 429
				case "transient":
					code = 503
				case "redirect":
					code = 302
				case "oversize":
					code = 200
					raw = strings.Repeat(" ", readStdoutLimit+1)
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			}))
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			id := "wanted-policy"
			want := 1
			switch fault {
			case "canceled":
				cancel()
				want = 0
			case "principal":
				common.account = "foreign@example.com"
				want = 0
			case "number":
				common.projectNumber = "987654321"
				want = 0
			case "invalid policy":
				id = "../other"
				want = 0
			case "deadline":
				c.commandTimeout = 50 * time.Millisecond
			}
			err := c.verifyBackupDenyPolicyAbsent(ctx, common, id)
			if err == nil || strings.Contains(err.Error(), "sensitive") || calls != want {
				t.Fatal("unsafe absence proof", err, calls)
			}
		})
	}
}

func TestDenyListAbsenceIsFresh(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "google"}[native], func(t *testing.T) {
			present := `{"policies":[{"name":"` + denyPolicyListParent("123456789") + `/wanted-policy"}]}`
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			scriptResponseSequence(t, sdk, "iam_policies_list", `{}`, present)
			calls := 0
			if native {
				n := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					raw := `{}`
					if calls > 1 {
						raw = present
					}
					return inheritedRoleHTTPResponse(req, raw, 200), nil
				}))
				c.googleIdentity = n.googleIdentity
			}
			c.reuseIdentities()
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if err := c.verifyBackupDenyPolicyAbsent(context.Background(), common, "wanted-policy"); err != nil {
				t.Fatal(err)
			}
			if err := c.verifyBackupDenyPolicyAbsent(context.Background(), common, "wanted-policy"); err == nil {
				t.Fatal("cached absence hid existing policy")
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			if native && (calls != 2 || strings.Contains(log, "iam policies list")) {
				t.Fatal("fallback or cache changed")
			}
			if !native && strings.Count(log, "iam policies list") != 2 {
				t.Fatal("legacy absence reused")
			}
		})
	}
}

func TestGoogleDenyListCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "path", "query", "malformed query", "http", "fragment", "conditional", "body"} {
		t.Run(fault, func(t *testing.T) {
			endpoint := "https://iam.googleapis.com/v2/" + strings.ReplaceAll(denyPolicyListParent("123456789"), "%", "%25") + "?alt=json&prettyPrint=false"
			req, _ := http.NewRequest("GET", endpoint, nil)
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "path":
				req.URL.Path += "/other"
			case "query":
				req.URL.RawQuery += "&pageToken=next"
			case "malformed query":
				req.URL.RawQuery += "&%zz"
			case "http":
				req.URL.Scheme = "http"
			case "fragment":
				req.URL.Fragment = "fragment"
			case "conditional":
				req.Header.Set("If-None-Match", "stale")
			case "body":
				req, _ = http.NewRequest("GET", endpoint, strings.NewReader(`{}`))
			}
			guard := googleDenyListHTTP{target: googleIdentityTarget{ProjectNumber: "123456789"}, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe dispatch"); return nil, nil })}
			if _, err := guard.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleDenyListInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit ADC required")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	defer r.closeIdle()
	c := &ReadClient{googleIdentity: r, commandTimeout: 30 * time.Second}
	for i := 0; i < 2; i++ {
		if err := c.verifyBackupDenyPolicyAbsent(ctx, common, "ctrldb-migration-list-read-probe"); err != nil {
			t.Fatal("scoped list absence unavailable", err)
		}
	}
}
