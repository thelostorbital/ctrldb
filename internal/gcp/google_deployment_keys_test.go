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

func TestGoogleDeploymentKeysProjectionSettlingAndRejection(t *testing.T) {
	for _, fault := range []string{"omitted", "empty", "large empty", "populated", "eventual", "forbidden", "absent", "quota", "transient", "no time", "canceled", "deadline", "oversize", "malformed", "null", "null keys", "array", "alias", "unknown", "duplicate", "missing name", "nonstring", "key material"} {
		t.Run(fault, func(t *testing.T) {
			item := `{"name":"projects/example-project/serviceAccounts/6001/keys/foreign","keyType":"USER_MANAGED"}`
			calls := 0
			r := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/6001/keys" || req.URL.Query().Get("fields") != "keys(name,keyType)" || req.URL.Query().Get("keyTypes") != "USER_MANAGED" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe key request")
				}
				body, code := `{}`, 200
				switch fault {
				case "empty":
					body = `{"keys":[]}`
				case "large empty":
					body = strings.Repeat(" ", 300<<10) + `{}`
				case "populated":
					body = `{"keys":[` + item + `]}`
				case "eventual":
					if calls < 3 {
						code = 404
					}
				case "forbidden":
					code = 403
				case "absent":
					code = 404
				case "quota":
					code = 429
				case "transient", "no time":
					code = 503
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				case "oversize":
					body = strings.Repeat(" ", readStdoutLimit+1)
				case "malformed":
					body = `{`
				case "null":
					body = `null`
				case "null keys":
					body = `{"keys":null}`
				case "array":
					body = `[]`
				case "alias":
					body = `{"Keys":[]}`
				case "unknown":
					body = `{"keys":[],"nextPageToken":"unexpected"}`
				case "duplicate":
					body = `{"keys":[],"keys":[]}`
				case "missing name":
					body = `{"keys":[{"keyType":"USER_MANAGED"}]}`
				case "nonstring":
					body = `{"keys":[{"name":123,"keyType":"USER_MANAGED"}]}`
				case "key material":
					body = `{"keys":[{"name":"fictional","keyType":"USER_MANAGED","privateKeyData":"sensitive"}]}`
				}
				if code != 200 {
					body = `{"error":{"message":"sensitive provider detail"}}`
				}
				return inheritedRoleHTTPResponse(req, body, code), nil
			}))
			now := time.Now().UTC()
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			until := now.Add(time.Minute)
			want := 1
			success := false
			switch fault {
			case "omitted", "empty", "large empty", "populated":
				success = true
			case "eventual":
				success = true
				want = 3
			case "forbidden", "absent", "quota", "transient", "oversize":
				want = identitySettleAttempts
			case "no time":
				until = now.Add(identitySettleDelay / 2)
			case "canceled":
				cancel()
				want = 0
			case "deadline":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 20*time.Millisecond)
				defer stop()
			}
			got, err := c.readDeploymentIdentityKeys(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, "6001", until)
			if calls != want || (err == nil) != success || (err != nil && len(got) != 0) || (err != nil && strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("key response/settling changed", calls, want, err)
			}
			if success {
				expected := "[]"
				if fault == "populated" {
					expected = "[" + item + "]"
				}
				if string(got) != expected {
					t.Fatal("key projection changed", string(got))
				}
			}
		})
	}
}

func TestGoogleDeploymentKeysCapability(t *testing.T) {
	target := googleDeploymentIdentityTarget{ancestryIdentity(), "6001"}
	for _, fault := range []string{"method", "host", "wildcard", "numeric ID", "fields", "key types", "malformed query", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://iam.googleapis.com/v1/"+target.name()+"/keys", nil)
			q := req.URL.Query()
			q.Set("alt", "json")
			q.Set("prettyPrint", "false")
			q.Set("fields", googleIAMKeysProjection)
			q.Set("keyTypes", "USER_MANAGED")
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "wildcard":
				req.URL.Path = "/v1/projects/-/serviceAccounts/6001/keys"
			case "numeric ID":
				req.URL.Path = "/v1/projects/example-project/serviceAccounts/6002/keys"
			case "key types":
				q.Set("keyTypes", "SYSTEM_MANAGED")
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
			guard := googleDeploymentKeysHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			if _, err := guard.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

func TestGoogleDeploymentKeysInstalled(t *testing.T) {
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
		raw, err := c.readDeploymentIdentityKeys(ctx, common, original.UniqueID, time.Now().Add(30*time.Second))
		if err != nil {
			t.Fatal("numeric keys", err)
		}
		count, err := iamParseUserManagedKeyCount(raw)
		if err != nil {
			t.Fatal("key projection", err)
		}
		if i > 0 && string(raw) != prior {
			t.Fatal("key inventory changed")
		}
		prior = string(raw)
		t.Log("scoped user-managed key count", count)
	}
	metadata, err = r.iamAccountDocument(ctx, googleIAMAccountTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, email})
	if err != nil {
		t.Fatal("final original metadata", err)
	}
	final, err := iamParseServiceAccount(metadata, common.project, email)
	if err != nil || final != original {
		t.Fatal("identity changed around key reads")
	}
}
