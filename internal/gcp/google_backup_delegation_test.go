// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func googleDelegationFixture(t *testing.T) (BackupConfigurationRequest, string) {
	t.Helper()
	r := backupTransferFixture(t)
	raw, e := TransferDelegationJSON(r, "operator@example.invalid")
	if e != nil {
		t.Fatal(e)
	}
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil {
		t.Fatal("fixture")
	}
	fields["etag"] = "delegation-etag"
	raw, e = json.Marshal(fields)
	if e != nil {
		t.Fatal(e)
	}
	return r, string(raw)
}

func TestGoogleBackupDelegationExactKeys(t *testing.T) {
	for _, key := range []string{"bindings", "etag", "version", "role", "members"} {
		for _, mode := range []string{"alias", "mixed", "conflicting"} {
			t.Run(key+"/"+mode, func(t *testing.T) {
				request, raw := googleDelegationFixture(t)
				var fields map[string]any
				if err := json.Unmarshal([]byte(raw), &fields); err != nil {
					t.Fatal(err)
				}
				object := fields
				if key == "role" || key == "members" {
					object = fields["bindings"].([]any)[0].(map[string]any)
				}
				alias := strings.ToUpper(key)
				object[alias] = object[key]
				switch mode {
				case "alias":
					delete(object, key)
				case "conflicting":
					object[alias] = nil
				}
				encoded, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				calls := 0
				c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					return inheritedRoleHTTPResponse(req, string(encoded), 200), nil
				}))
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				got, err := c.readBackupDelegation(context.Background(), common, request, "operator@example.invalid")
				if err == nil || got != (BackupDelegationObservation{}) || calls != 1 {
					t.Fatal("noncanonical delegation key accepted", err)
				}
			})
		}
	}
}

func TestGoogleBackupDelegationPreservesCanonicalPolicy(t *testing.T) {
	for _, fault := range []string{"none", "version omitted", "unknown", "condition", "extra member", "wrong operator", "extra binding", "duplicate", "folded", "missing etag", "null", "trailing", "oversize", "unauthorized", "redirect", "denied", "absent", "quota", "transient", "canceled", "deadline", "identity", "number", "invalid id"} {
		t.Run(fault, func(t *testing.T) {
			request, good := googleDelegationFixture(t)
			raw := good
			var fields map[string]any
			_ = json.Unmarshal([]byte(raw), &fields)
			switch fault {
			case "version omitted":
				delete(fields, "version")
			case "unknown":
				fields["auditConfigs"] = []any{}
			case "condition":
				fields["bindings"].([]any)[0].(map[string]any)["condition"] = map[string]string{"expression": "true", "title": "unexpected"}
			case "extra member":
				fields["bindings"].([]any)[0].(map[string]any)["members"] = []string{"allUsers"}
			case "wrong operator":
				fields["bindings"].([]any)[1].(map[string]any)["members"] = []string{"user:foreign@example.invalid"}
			case "extra binding":
				fields["bindings"] = append(fields["bindings"].([]any), map[string]any{"role": "roles/owner", "members": []string{"allUsers"}})
			case "folded":
				fields["Etag"] = fields["etag"]
				delete(fields, "etag")
			case "missing etag":
				delete(fields, "etag")
			case "null":
				fields["bindings"] = nil
			}
			encoded, _ := json.Marshal(fields)
			raw = string(encoded)
			switch fault {
			case "duplicate":
				raw = `{"etag":"other",` + raw[1:]
			case "trailing":
				raw += `{}`
			case "oversize":
				raw = strings.Repeat(" ", googleBackupDelegationLimit+1) + raw
			}
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.Method != "POST" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+request.DR.Writer.UniqueID+":getIamPolicy" || req.URL.Query().Get("options.requestedPolicyVersion") != "3" || len(req.URL.Query()) != 3 || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
					t.Fatal("unbound numeric policy request or retry")
				}
				status := 200
				switch fault {
				case "unauthorized":
					status = 401
				case "redirect":
					status = 302
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "transient":
					status = 503
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if status != 200 {
					return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive provider text"}}`, status), nil
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			}))
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "deadline":
				c.commandTimeout = 50 * time.Millisecond
			case "identity":
				common.account = "foreign@example.com"
			case "number":
				common.projectNumber = "987654321"
			case "invalid id":
				request.DR.Writer.UniqueID = "../foreign"
			}
			got, e := c.readBackupDelegation(ctx, common, request, "operator@example.invalid")
			if fault == "none" || fault == "version omitted" {
				expected, err := compareBackupDelegation([]byte(raw), request, "operator@example.invalid", c.clock().UTC())
				if e != nil || err != nil || got != expected || calls != 1 {
					t.Fatal("canonical policy evidence changed", e)
				}
			} else if e == nil || got != (BackupDelegationObservation{}) || strings.Contains(e.Error(), "sensitive") {
				t.Fatal("unsafe evidence accepted or leaked", e)
			}
			if (fault == "identity" || fault == "number" || fault == "invalid id" || fault == "canceled") && calls != 0 {
				t.Fatal("invalid target dispatched")
			}
		})
	}
}

func TestGoogleBackupDelegationReuseFreshnessAndDrift(t *testing.T) {
	request, raw := googleDelegationFixture(t)
	calls := 0
	c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, raw, 200), nil
	}))
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, n int, wantError bool) {
		t.Helper()
		raw, e := c.googleBackupDelegationPolicy(ctx, common, request.DR.Writer.UniqueID)
		var got BackupDelegationObservation
		if e == nil {
			got, e = compareBackupDelegation(raw, request, "operator@example.invalid", c.clock().UTC())
		}
		if (e != nil) != wantError || calls != n || (wantError && got != (BackupDelegationObservation{})) {
			t.Fatal("cache/freshness changed", e, calls, n)
		}
	}
	check(context.Background(), 1, false)
	check(context.Background(), 1, false)
	check(withFreshReads(context.Background()), 2, false)
	noteProviderMutation("identity")
	check(context.Background(), 3, false)
	noteProviderMutation("transfer")
	check(context.Background(), 4, false)
	noteProviderMutation("all")
	check(context.Background(), 5, false)
	raw = strings.ReplaceAll(raw, "roles/iam.serviceAccountUser", "roles/owner")
	check(withFreshReads(context.Background()), 6, true)
}

func TestGoogleNumericAccountPolicyRejectsRetargetAndMutation(t *testing.T) {
	target := googleNumericAccountPolicyTarget{Identity: googleIdentityTarget{Account: testHumanAccount, Project: testProject}, UniqueID: "123456789012345678901"}
	for _, fault := range []string{"project", "email", "method", "path", "host", "fields", "version", "duplicate", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			candidate := target
			req, _ := http.NewRequest("POST", "https://iam.googleapis.com/v1/"+target.name()+":getIamPolicy?alt=json&prettyPrint=false&options.requestedPolicyVersion=3", nil)
			switch fault {
			case "project":
				candidate.Identity.Project = "-"
			case "email":
				candidate.UniqueID = "replacement@example-project.iam.gserviceaccount.com"
			case "method":
				req.Method = "DELETE"
			case "path":
				req.URL.Path = strings.Replace(req.URL.Path, ":getIamPolicy", ":setIamPolicy", 1)
			case "host":
				req.URL.Host = "other.googleapis.com"
			case "fields":
				req.URL.RawQuery += "&fields=bindings,etag,version"
			case "version":
				req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "Version=3", "Version=1", 1)
			case "duplicate":
				req.URL.RawQuery += "&options.requestedPolicyVersion=3"
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			}
			transport := &googleNumericAccountPolicyHTTP{target: candidate, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unexpected capability dispatched")
				return nil, nil
			})}
			if response, e := transport.RoundTrip(req); e == nil || response != nil {
				t.Fatal("unsafe transport accepted")
			}
		})
	}
}

func TestGoogleBackupDelegationAlwaysRefreshesObservation(t *testing.T) {
	request, raw := googleDelegationFixture(t)
	calls := 0
	c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, raw, 200), nil
	}))
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	first, e := c.readBackupDelegation(context.Background(), common, request, "operator@example.invalid")
	if e != nil {
		t.Fatal(e)
	}
	raw = strings.ReplaceAll(raw, "delegation-etag", "changed-etag")
	second, e := c.readBackupDelegation(context.Background(), common, request, "operator@example.invalid")
	if e != nil || calls != 2 || first == second || second.Etag != "changed-etag" {
		t.Fatal("replication bracket reused policy", e, calls)
	}
}

func TestBackupDelegationLegacyFreshObservation(t *testing.T) {
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	if e := os.Mkdir(filepath.Join(sdk, "responses"), 0700); e != nil {
		t.Fatal(e)
	}
	request, raw := googleDelegationFixture(t)
	scriptResponseSequence(t, sdk, "iam_service-accounts_get-iam-policy_"+request.DR.Writer.UniqueID, raw, strings.ReplaceAll(raw, "delegation-etag", "changed-etag"))
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	first, e := c.readBackupDelegation(context.Background(), common, request, "operator@example.invalid")
	if e != nil {
		t.Fatal(e)
	}
	second, e := c.readBackupDelegation(context.Background(), common, request, "operator@example.invalid")
	if e != nil || first == second || second.Etag != "changed-etag" {
		t.Fatal("legacy bracket reused policy", e)
	}
	log, e := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if e != nil || strings.Count(string(log), "iam service-accounts get-iam-policy "+request.DR.Writer.UniqueID) != 2 {
		t.Fatal("fresh read dispatch changed", e)
	}
}

// This probe verifies numeric addressing and full response compatibility only.
// Exact positive delegation grants require separate composite workflow evidence.
func TestGoogleNumericAccountPolicyInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit scoped identity required")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if common.projectNumber == "" {
		t.Fatal("project identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	defer r.closeIdle()
	c := &IAMClient{googleIdentity: r, commandTimeout: iamMaxCommandTimeout}
	accounts, e := c.listServiceAccounts(ctx, common)
	if e != nil {
		t.Fatal("scoped discovery failed", e)
	}
	for email, id := range accounts {
		if !strings.HasPrefix(email, "ctrldb-") || !strings.HasSuffix(email, "@"+common.project+".iam.gserviceaccount.com") {
			continue
		}
		target := googleNumericAccountPolicyTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, UniqueID: id}
		first, e := r.numericAccountPolicyDocument(ctx, target)
		if e != nil {
			t.Fatal("numeric policy read failed", e)
		}
		second, e := r.numericAccountPolicyDocument(ctx, target)
		if e != nil {
			t.Fatal("numeric policy repeat failed", e)
		}
		var a, b backupAllowPolicy
		if !backupAllowExactKeys(first) || !backupAllowExactKeys(second) || decodeNetworkProviderJSON(first, &a) != nil || decodeNetworkProviderJSON(second, &b) != nil || !iamEtagPattern.MatchString(a.Etag) {
			t.Fatal("unexpected full policy schema")
		}
		ca, _ := json.Marshal(a)
		cb, _ := json.Marshal(b)
		if string(ca) != string(cb) {
			t.Fatal("policy changed during observation")
		}
		after, e := c.listServiceAccounts(ctx, common)
		if e != nil || after[email] != id {
			t.Fatal("original identity changed", e)
		}
		t.Log("numeric policy transport verified; exact delegation grants not asserted")
		return
	}
	t.Fatal("no scoped existing CtrlDB service account")
}
