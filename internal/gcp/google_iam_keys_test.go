// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGoogleIAMKeysRejectsFailureAndInterruption(t *testing.T) {
	for _, fault := range []string{"unknown", "duplicate", "missing name", "missing type", "null keys", "wrong keys", "unexpected page", "null", "trailing", "oversize", "forbidden", "absent", "quota", "transient", "redirect", "identity", "canceled", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			raw, code, calls := `{"keys":[]}`, 200, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				switch fault {
				case "unknown":
					raw = `{"future":true,` + raw[1:]
				case "duplicate":
					raw = `{"keys":[],` + raw[1:]
				case "missing name":
					raw = `{"keys":[{"keyType":"USER_MANAGED"}]}`
				case "missing type":
					raw = `{"keys":[{"name":"key"}]}`
				case "null keys":
					raw = `{"keys":null}`
				case "wrong keys":
					raw = `{"keys":{}}`
				case "unexpected page":
					raw = `{"keys":[],"nextPageToken":"unexpected"}`
				case "null":
					raw = "null"
				case "trailing":
					raw += "{}"
				case "oversize":
					raw = strings.Repeat(" ", iamStdoutLimit+1)
				case "forbidden":
					code = 403
				case "absent":
					code = 404
				case "quota":
					code = 429
				case "transient":
					code = 503
				case "redirect":
					code = 302
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if code != 200 {
					raw = `{"error":{"message":"sensitive provider details"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			}))
			client := &IAMClient{googleIdentity: c.googleIdentity, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project"}
			if fault == "identity" {
				common.account = "foreign@example.com"
			}
			if fault == "canceled" {
				cancel()
			}
			if fault == "deadline" {
				client.commandTimeout = 50 * time.Millisecond
			}
			got, err := client.readAccountKeysDocument(ctx, common, googleIAMAccountEmail)
			if err == nil || len(got) != 0 || calls > 1 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("failed read accepted/replayed/leaked", err, calls)
			}
			if (fault == "identity" || fault == "canceled") && calls != 0 {
				t.Fatal("dispatch before identity")
			}
		})
	}
}

func TestGoogleIAMKeysExactFilterAndProjection(t *testing.T) {
	for _, fixture := range []struct {
		raw   string
		count int
	}{{`{}`, 0}, {`{"keys":[]}`, 0}, {`{"keys":[{"name":"projects/example-project/serviceAccounts/fixture@example-project.iam.gserviceaccount.com/keys/fictional","keyType":"USER_MANAGED"}]}`, 1}} {
		calls := 0
		reader := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+googleIAMAccountEmail+"/keys" || req.URL.Query().Get("keyTypes") != "USER_MANAGED" || req.URL.Query().Get("fields") != googleIAMKeysProjection || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
				t.Fatal("unbound keys request")
			}
			return inheritedRoleHTTPResponse(req, fixture.raw, 200), nil
		}))
		client := &IAMClient{googleIdentity: reader.googleIdentity, commandTimeout: time.Second}
		for i := 0; i < 2; i++ {
			raw, err := client.readAccountKeysDocument(context.Background(), commandContext{account: "operator@example.com", project: testProject}, googleIAMAccountEmail)
			if err != nil {
				t.Fatal(err)
			}
			count, err := iamParseUserManagedKeyCount(raw)
			if err != nil || count != fixture.count {
				t.Fatal("key evidence changed", err)
			}
		}
		if calls != 2 {
			t.Fatal("stale key observation")
		}
	}
}
func TestGoogleIAMKeysRejectsRetargetAndMutation(t *testing.T) {
	target := googleIAMAccountTarget{Identity: googleIdentityTarget{Account: testHumanAccount, Project: testProject}, Email: googleIAMAccountEmail}
	for _, fault := range []string{"project", "email", "method", "path", "host", "fields", "filter", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			candidate := target
			req, _ := http.NewRequest("GET", "https://iam.googleapis.com/v1/"+target.name()+"/keys?alt=json&prettyPrint=false&keyTypes=USER_MANAGED&fields="+googleIAMKeysProjection, nil)
			switch fault {
			case "project":
				candidate.Identity.Project = "-"
			case "email":
				candidate.Email = "fixture@foreign-project.iam.gserviceaccount.com"
			case "method":
				req.Method = "DELETE"
			case "path":
				req.URL.Path += "/keys"
			case "host":
				req.URL.Host = "other.googleapis.com"
			case "fields":
				req.URL.RawQuery += "&fields=privateKeyData"
			case "filter":
				req.URL.RawQuery += "&keyTypes=SYSTEM_MANAGED"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			}
			transport := &googleIAMKeysHTTP{target: candidate, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unexpected capability dispatched")
				return nil, nil
			})}
			if response, err := transport.RoundTrip(req); err == nil || response != nil {
				t.Fatal("unsafe transport accepted")
			}
		})
	}
}

func TestGoogleIAMKeysInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit compatibility target not configured")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if common.projectNumber == "" {
		t.Fatal("explicit project identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := &IAMClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: iamMaxCommandTimeout}
	accounts, err := c.listServiceAccounts(ctx, common)
	if err != nil {
		t.Fatal("live account list failed", err)
	}
	for email, id := range accounts {
		if !strings.HasPrefix(email, "ctrldb-") || !strings.HasSuffix(email, "@"+common.project+".iam.gserviceaccount.com") {
			continue
		}
		first, err := c.verifyServiceAccount(ctx, common, email)
		if err != nil || first.UniqueID != id {
			t.Fatal("live metadata/key proof failed", err)
		}
		second, err := c.verifyServiceAccount(ctx, common, email)
		if err != nil || second.UniqueID != id {
			t.Fatal("second live metadata/key proof failed", err)
		}
		return
	}
	t.Fatal("no scoped CtrlDB account available for key verification")
}
