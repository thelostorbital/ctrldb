// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleBackupWriterAccountPreservesOriginalReceipt(t *testing.T) {
	for _, fault := range []string{"none", "disabled omitted", "replacement", "disabled", "etag", "name", "email", "project", "unknown", "duplicate", "null", "trailing", "oversize", "forbidden", "absent", "quota", "transient", "canceled", "deadline", "principal", "project number"} {
		t.Run(fault, func(t *testing.T) {
			expected := backupTransferFixture(t).DR.Writer
			original, _ := json.Marshal(expected)
			var fields map[string]any
			_ = json.Unmarshal(original, &fields)
			switch fault {
			case "disabled omitted":
				delete(fields, "disabled")
			case "replacement":
				fields["uniqueId"] = "923456789012345678901"
			case "disabled":
				fields["disabled"] = true
			case "etag":
				fields["etag"] = "changed-etag"
			case "name":
				fields["name"] = "projects/foreign-project/serviceAccounts/" + expected.Email
			case "email":
				fields["email"] = "foreign@example-project.iam.gserviceaccount.com"
			case "project":
				fields["projectId"] = "foreign-project"
			case "unknown":
				fields["future"] = true
			}
			encoded, _ := json.Marshal(fields)
			raw := string(encoded)
			switch fault {
			case "duplicate":
				raw = `{"etag":"duplicate",` + raw[1:]
			case "null":
				raw = "null"
			case "trailing":
				raw += `{}`
			case "oversize":
				raw = strings.Repeat(" ", iamStdoutLimit+1)
			}
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+expected.Email || req.URL.Query().Get("fields") != googleIAMAccountProjection || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unbound metadata or retry")
				}
				code := 200
				switch fault {
				case "forbidden":
					code = 403
				case "absent":
					code = 404
				case "quota":
					code = 429
				case "transient":
					code = 503
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if code != 200 {
					return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive provider data"}}`, code), nil
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			}))
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "deadline":
				c.commandTimeout = 50 * time.Millisecond
			case "principal":
				common.account = "foreign@example.com"
			case "project number":
				common.projectNumber = "987654321"
			}
			err := c.verifyBackupWriterAccount(ctx, common, expected)
			valid := fault == "none" || fault == "disabled omitted"
			if (err == nil) != valid || (err != nil && strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("receipt validation changed", err)
			}
			if valid {
				parsed, e := iamParseServiceAccount([]byte(raw), common.project, expected.Email)
				if e != nil || parsed != expected {
					t.Fatal("original metadata mapping changed")
				}
			}
			if (fault == "principal" || fault == "project number" || fault == "canceled") && calls != 0 {
				t.Fatal("unverified metadata dispatched")
			}
		})
	}
}

func TestGoogleBackupWriterAccountStopsBeforeUnsafeKeys(t *testing.T) {
	for _, fault := range []string{"replacement", "disabled", "metadata denied", "user key", "key failure"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			c.clock = func() time.Time { return time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC) }
			request := backupConfigurationFixture(t, sdk)
			expected := request.Home.Writer
			observed := expected
			if fault == "replacement" {
				observed.UniqueID = "923456789012345678901"
			}
			if fault == "disabled" {
				observed.Disabled = true
			}
			raw, _ := json.Marshal(observed)
			calls, keyCalls := 0, 0
			native := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/keys") {
					keyCalls++
					if req.Method != "GET" || req.URL.Query().Get("keyTypes") != "USER_MANAGED" || req.URL.Query().Get("fields") != googleIAMKeysProjection {
						t.Fatal("unsafe key read")
					}
					if fault == "key failure" {
						return inheritedRoleHTTPResponse(req, `{}`, 503), nil
					}
					return inheritedRoleHTTPResponse(req, `{"keys":[{"name":"projects/example-project/serviceAccounts/fixture/keys/key","keyType":"USER_MANAGED"}]}`, 200), nil
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+expected.Email {
					t.Fatal("unexpected account request")
				}
				code := 200
				if fault == "metadata denied" {
					code = 403
				}
				return inheritedRoleHTTPResponse(req, string(raw), code), nil
			}))
			c.googleIdentity = native.googleIdentity
			metadata, err := os.ReadFile(filepath.Join(sdk, "responses", "storage_buckets_describe_gs:__"+request.HomeBucket.Identity.Name))
			if err != nil {
				t.Fatal(err)
			}
			policy, err := os.ReadFile(filepath.Join(sdk, "responses", "storage_buckets_get-iam-policy_gs:__"+request.HomeBucket.Identity.Name))
			if err != nil {
				t.Fatal(err)
			}
			base, bucketCalls := c.googleIdentity.base, 0
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					return base.RoundTrip(req)
				}
				// The bucket's allow policy is read after its metadata and
				// before the writer checks.
				if req.URL.Path == "/storage/v1/b/"+request.HomeBucket.Identity.Name+"/iam" {
					if req.Method != http.MethodGet || bucketCalls != 1 || calls != 0 || keyCalls != 0 {
						t.Fatal("bucket policy scope or writer ordering changed")
					}
					return inheritedRoleHTTPResponse(req, string(policy), http.StatusOK), nil
				}
				bucketCalls++
				if req.Method != http.MethodGet || req.URL.Path != "/storage/v1/b/"+request.HomeBucket.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields() || req.Header.Get("X-Goog-User-Project") != "example-project" || calls != 0 || keyCalls != 0 || bucketCalls != 1 {
					t.Fatal("bucket metadata scope or writer ordering changed")
				}
				return inheritedRoleHTTPResponse(req, string(metadata), http.StatusOK), nil
			})
			got, e := c.readBackupConfigurationBucket(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}, request.Home, request.HomeBucket, request.HomePolicyUID, c.clock().UTC())
			if e == nil || got != (backupConfigurationBucket{}) || calls != 1 || bucketCalls != 1 {
				log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
				t.Fatal("unsafe writer admitted", e, calls, string(log))
			}
			data, e := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if e != nil {
				t.Fatal(e)
			}
			log := string(data)
			wantKeys := 0
			if fault == "user key" || fault == "key failure" {
				wantKeys = 1
			}
			if keyCalls != wantKeys || strings.Contains(log, "storage buckets describe") || strings.Contains(log, "iam service-accounts keys list") || strings.Contains(log, "iam service-accounts describe") || strings.Contains(log, " set-iam-policy ") {
				t.Fatal("metadata/key order or mutation changed")
			}
		})
	}
}

func TestBackupWriterAccountRefreshesOriginalIdentity(t *testing.T) {
	expected := backupTransferFixture(t).DR.Writer
	first, _ := json.Marshal(expected)
	replacement := expected
	replacement.UniqueID = "923456789012345678901"
	second, _ := json.Marshal(replacement)
	calls := 0
	c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		raw := first
		if calls > 1 {
			raw = second
		}
		return inheritedRoleHTTPResponse(req, string(raw), 200), nil
	}))
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	if e := c.verifyBackupWriterAccount(context.Background(), common, expected); e != nil {
		t.Fatal(e)
	}
	if e := c.verifyBackupWriterAccount(context.Background(), common, expected); e == nil {
		t.Fatal("replacement hidden by metadata cache")
	}
	if calls != 2 {
		t.Fatal("metadata not refreshed")
	}
}

func TestGoogleBackupWriterAccountInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit scoped account required")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if common.projectNumber == "" {
		t.Fatal("explicit project number required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	reader := newGoogleIdentityReader(filename)
	defer reader.closeIdle()
	iamClient := &IAMClient{googleIdentity: reader, commandTimeout: iamMaxCommandTimeout}
	accounts, e := iamClient.listServiceAccounts(ctx, common)
	if e != nil {
		t.Fatal("scoped discovery", e)
	}
	for email, id := range accounts {
		if !strings.HasPrefix(email, "ctrldb-") || !strings.HasSuffix(email, "@"+common.project+".iam.gserviceaccount.com") {
			continue
		}
		raw, e := iamClient.readAccountDocument(ctx, common, email)
		if e != nil {
			t.Fatal("original metadata", e)
		}
		expected, e := iamParseServiceAccount(raw, common.project, email)
		if e != nil || expected.UniqueID != id || expected.Disabled {
			t.Fatal("original identity mismatch", e)
		}
		c := &ReadClient{googleIdentity: reader, commandTimeout: 30 * time.Second}
		for i := 0; i < 2; i++ {
			if e := c.verifyBackupWriterAccount(ctx, common, expected); e != nil {
				t.Fatal("writer metadata verification", e)
			}
		}
		return
	}
	t.Fatal("no scoped account available")
}
