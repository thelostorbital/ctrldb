// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestGoogleDeploymentPolicySettlingAndBounds(t *testing.T) {
	for _, fault := range []string{"eventual", "exhausted", "no time", "canceled", "deadline", "oversize", "principal", "project number", "selector"} {
		t.Run(fault, func(t *testing.T) {
			raw := []byte(`{"etag":"ACAB","version":3}`)
			calls := 0
			reader := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if fault == "oversize" {
					return inheritedRoleHTTPResponse(req, strings.Repeat(" ", readStdoutLimit+1), 200), nil
				}
				if fault != "eventual" || calls < 3 {
					return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive provider detail"}}`, 503), nil
				}
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			}))
			now := time.Now().UTC()
			c := &ReadClient{googleIdentity: reader, commandTimeout: time.Second, clock: func() time.Time { return now }}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			id, until := "6001", now.Add(time.Minute)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := identitySettleAttempts
			switch fault {
			case "eventual":
				want = 3
			case "no time":
				until = now.Add(identitySettleDelay / 2)
				want = 1
			case "canceled":
				cancel()
				want = 0
			case "deadline":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 20*time.Millisecond)
				defer stop()
				want = 1
			case "principal":
				common.account = "other@example.com"
				want = 0
			case "project number":
				common.projectNumber = "987654321"
				want = 0
			case "selector":
				id = "ctrldb-example-host@example-project.iam.gserviceaccount.com"
				want = 0
			}
			got, err := c.readDeploymentIdentityPolicy(ctx, common, id, until)
			if calls != want || (err == nil) != (fault == "eventual") || (err != nil && len(got) != 0) || (err != nil && strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("settling/bounds changed", calls, want, err)
			}
			if err == nil && string(got) != string(raw) {
				t.Fatal("raw metadata changed")
			}
		})
	}
}

func TestGoogleDeploymentPolicyCapability(t *testing.T) {
	target := googleDeploymentIdentityTarget{ancestryIdentity(), "6001"}
	for _, fault := range []string{"method", "host", "wildcard", "numeric ID", "fields", "malformed query", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("POST", "https://iam.googleapis.com/v1/"+target.name()+":getIamPolicy", nil)
			q := req.URL.Query()
			q.Set("alt", "json")
			q.Set("prettyPrint", "false")
			q.Set("fields", googleDeploymentPolicyProjection)
			q.Set("options.requestedPolicyVersion", "3")
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "wildcard":
				req.URL.Path = "/v1/projects/-/serviceAccounts/6001"
			case "numeric ID":
				req.URL.Path = "/v1/projects/example-project/serviceAccounts/6002"
			case "fields":
				q.Set("fields", "*")
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			case "conditional":
				req.Header.Set("If-None-Match", "stale")
			}
			req.URL.RawQuery = q.Encode()
			if fault == "malformed query" {
				req.URL.RawQuery += "&%zz"
			}
			guard := googleDeploymentPolicyHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			if _, err := guard.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleDeploymentPolicyRawSuccessStopsSettling(t *testing.T) {
	for _, body := range []string{`{"etag":"ACAB","version":3}`, `{"etag":"ACAB","bindings":[]}`, `{"etag":"ACAB","bindings":[{"role":"roles/viewer","members":["user:other@example.com"]}]}`, `{`, `null`, `[]`, ``, `{"etag":"ACAB","etag":"AQAB"}`, `{"unknown":true}`, strings.Repeat(" ", 300<<10) + `{}`} {
		calls := 0
		r := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Method != "POST" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/6001:getIamPolicy" || req.URL.Query().Get("options.requestedPolicyVersion") != "3" || req.URL.Query().Get("fields") != "bindings,etag,version" || req.Header.Get("X-Goog-User-Project") != "example-project" || (req.Body != nil && req.Body != http.NoBody) {
				t.Fatal("policy request changed")
			}
			return inheritedRoleHTTPResponse(req, body, 200), nil
		}))
		now := time.Now()
		c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
		got, err := c.readDeploymentIdentityPolicy(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, "6001", now.Add(time.Minute))
		if err != nil || calls != 1 || string(got) != body {
			t.Fatal("successful policy response was changed or retried", calls, err)
		}
	}
}

func TestGoogleDeploymentPolicyInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit ADC required")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	defer r.closeIdle()
	accounts, err := (&IAMClient{googleIdentity: r, commandTimeout: iamMaxCommandTimeout}).listServiceAccounts(ctx, common)
	if err != nil {
		t.Fatal("scoped accounts", err)
	}
	names := []string{}
	for email := range accounts {
		if strings.HasPrefix(email, "ctrldb-") && strings.HasSuffix(email, "@"+common.project+".iam.gserviceaccount.com") {
			names = append(names, email)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatal("no scoped CtrlDB account")
	}
	email := names[0]
	metadata, err := r.iamAccountDocument(ctx, googleIAMAccountTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, email})
	if err != nil {
		t.Fatal("original metadata", err)
	}
	original, err := iamParseServiceAccount(metadata, common.project, email)
	if err != nil || original.UniqueID != accounts[email] {
		t.Fatal("original identity")
	}
	c := &ReadClient{googleIdentity: r, commandTimeout: 30 * time.Second, clock: time.Now}
	var prior string
	for i := 0; i < 2; i++ {
		raw, err := c.readDeploymentIdentityPolicy(ctx, common, original.UniqueID, time.Now().Add(30*time.Second))
		if err != nil {
			t.Fatal("numeric policy", err)
		}
		var policy iamPolicyWire
		if decodeNetworkProviderJSON(raw, &policy) != nil || !backupAuditExactJSON(raw, "bindings etag version") || !iamEtagPattern.MatchString(policy.Etag) || (policy.Version != 0 && policy.Version != 1 && policy.Version != 3) {
			t.Fatal("policy projection")
		}
		if i > 0 && string(raw) != prior {
			t.Fatal("policy changed")
		}
		prior = string(raw)
		t.Log("scoped direct policy binding count", len(policy.Bindings))
	}
	metadata, err = r.iamAccountDocument(ctx, googleIAMAccountTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, email})
	if err != nil {
		t.Fatal("final original metadata", err)
	}
	final, err := iamParseServiceAccount(metadata, common.project, email)
	if err != nil || final != original {
		t.Fatal("identity changed around policy reads")
	}
}
