// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const googleIAMAccountEmail = "fixture@example-project.iam.gserviceaccount.com"

func TestGoogleIAMAccountExactMetadataAndKeyCheck(t *testing.T) {
	sim := newIAMSimulator(t)
	sim.accounts[googleIAMAccountEmail] = "123456789012345678901"
	c := testIAMClient(t, sim)
	connectGoogleIAMRole(t, c, sim)
	base := c.googleIdentity.base
	calls, keyCalls := 0, 0
	c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "iam.googleapis.com" {
			if strings.HasSuffix(req.URL.Path, "/keys") {
				keyCalls++
				return base.RoundTrip(req)
			}
			calls++
			if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+googleIAMAccountEmail || req.URL.Query().Get("fields") != googleIAMAccountProjection || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
				t.Fatal("unbound metadata request")
			}
		}
		return base.RoundTrip(req)
	})
	want, err := iamParseServiceAccount([]byte(sim.serviceAccountJSON(googleIAMAccountEmail)), testProject, googleIAMAccountEmail)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		got, err := c.verifyServiceAccount(context.Background(), commandContext{account: testHumanAccount, project: testProject}, googleIAMAccountEmail)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("metadata changed", err)
		}
	}
	if calls != 2 || sim.countCalls("iam service-accounts describe") != 0 || keyCalls != 2 || sim.countCalls("iam service-accounts keys list") != 0 {
		t.Fatal("stale read,legacy dispatch or omitted key verification", calls)
	}
}

func TestGoogleIAMAccountRejectsMetadataBeforeKeys(t *testing.T) {
	for _, fault := range []string{"name", "email", "project", "numeric ID", "etag", "unknown", "duplicate", "null", "trailing", "oversize", "disabled", "user key", "key failure", "forbidden", "absent", "quota", "transient", "redirect", "identity", "canceled", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)
			sim.accounts[googleIAMAccountEmail] = "123456789012345678901"
			if fault == "user key" {
				sim.keys[googleIAMAccountEmail] = 1
			}
			if fault == "key failure" {
				sim.failCommand = "iam service-accounts keys"
			}
			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			base := c.googleIdentity.base
			calls, keyCalls := 0, 0
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if fault == "identity" && req.URL.Host == "www.googleapis.com" {
					return inheritedRoleHTTPResponse(req, `{"email":"foreign@example.com","verified_email":true}`, 200), nil
				}
				if req.URL.Host != "iam.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.HasSuffix(req.URL.Path, "/keys") {
					keyCalls++
					return base.RoundTrip(req)
				}
				calls++
				raw, code := sim.serviceAccountJSON(googleIAMAccountEmail), 200
				switch fault {
				case "name":
					raw = strings.Replace(raw, "projects/example-project/serviceAccounts/", "projects/foreign-project/serviceAccounts/", 1)
				case "email":
					raw = strings.Replace(raw, `"email":"fixture@`, `"email":"another@`, 1)
				case "project":
					raw = strings.Replace(raw, `"projectId":"example-project"`, `"projectId":"foreign-project"`, 1)
				case "numeric ID":
					raw = strings.Replace(raw, "123456789012345678901", "invalid-id", 1)
				case "etag":
					raw = strings.Replace(raw, `"BwYz"`, `""`, 1)
				case "unknown":
					raw = `{"future":true,` + raw[1:]
				case "duplicate":
					raw = `{"etag":"different",` + raw[1:]
				case "null":
					raw = "null"
				case "trailing":
					raw += "{}"
				case "oversize":
					raw = strings.Repeat(" ", iamStdoutLimit+1)
				case "disabled":
					raw = `{"disabled":true,` + raw[1:]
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
					raw = `{"error":{"message":"sensitive provider text"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "deadline" {
				c.commandTimeout = 50 * time.Millisecond
			}
			got, err := c.verifyServiceAccount(ctx, commandContext{account: testHumanAccount, project: testProject}, googleIAMAccountEmail)
			if err == nil || got.Email != "" || calls > 1 || sim.mutations != 0 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("invalid metadata/key result accepted,replayed or leaked", err, calls)
			}
			keys := 0
			if fault == "user key" || fault == "key failure" {
				keys = 1
			}
			if keyCalls != keys || sim.countCalls("iam service-accounts keys list") != 0 {
				t.Fatal("key check preceded metadata validation")
			}
			if (fault == "identity" || fault == "canceled") && calls != 0 {
				t.Fatal("unverified metadata dispatch")
			}
			if fault == "disabled" {
				assertIAMFailure(t, fault, err, IAMFailureDrift)
			}
		})
	}
}

func TestGoogleIAMAccountRejectsRetargetAndMutation(t *testing.T) {
	target := googleIAMAccountTarget{Identity: googleIdentityTarget{Account: testHumanAccount, Project: testProject}, Email: googleIAMAccountEmail}
	for _, fault := range []string{"project", "email", "method", "path", "host", "fields", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			candidate := target
			req, _ := http.NewRequest("GET", "https://iam.googleapis.com/v1/"+target.name()+"?alt=json&prettyPrint=false&fields="+googleIAMAccountProjection, nil)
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
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			}
			transport := &googleIAMAccountHTTP{target: candidate, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unexpected capability dispatched")
				return nil, nil
			})}
			if response, err := transport.RoundTrip(req); err == nil || response != nil {
				t.Fatal("unsafe transport accepted")
			}
		})
	}
}

func TestGoogleIAMAccountInstalled(t *testing.T) {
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
		raw, err := c.readAccountDocument(ctx, common, email)
		if err != nil {
			t.Fatal("live metadata failed", err)
		}
		first, err := iamParseServiceAccount(raw, common.project, email)
		if err != nil || first.UniqueID != id {
			t.Fatal("live metadata identity mismatch")
		}
		raw, err = c.readAccountDocument(ctx, common, email)
		if err != nil {
			t.Fatal("second live metadata failed", err)
		}
		second, err := iamParseServiceAccount(raw, common.project, email)
		if err != nil || !reflect.DeepEqual(first, second) {
			t.Fatal("live metadata changed")
		}
		return
	}
	t.Fatal("no scoped CtrlDB account available for metadata verification")
}
