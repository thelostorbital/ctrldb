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

func TestGoogleBackupWriterKeysRejectsAnyKeyOrUnknownEvidence(t *testing.T) {
	for _, fault := range []string{"omitted empty", "explicit empty", "user key", "missing name", "missing type", "unknown", "duplicate", "null", "trailing", "oversize", "forbidden", "absent", "quota", "transient", "canceled", "deadline", "principal", "project number", "cross project"} {
		t.Run(fault, func(t *testing.T) {
			email := backupTransferFixture(t).DR.Writer.Email
			raw := `{}`
			switch fault {
			case "explicit empty":
				raw = `{"keys":[]}`
			case "user key":
				raw = `{"keys":[{"name":"projects/example-project/serviceAccounts/fixture/keys/key","keyType":"USER_MANAGED"}]}`
			case "missing name":
				raw = `{"keys":[{"keyType":"USER_MANAGED"}]}`
			case "missing type":
				raw = `{"keys":[{"name":"key"}]}`
			case "unknown":
				raw = `{"keys":[],"privateKeyData":"sensitive fictional data"}`
			case "duplicate":
				raw = `{"keys":[],"keys":[]}`
			case "null":
				raw = `{"keys":null}`
			case "trailing":
				raw += `{}`
			case "oversize":
				raw = strings.Repeat(" ", iamStdoutLimit+1)
			}
			calls := 0
			c := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+email+"/keys" || req.URL.Query().Get("fields") != googleIAMKeysProjection || req.URL.Query().Get("keyTypes") != "USER_MANAGED" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe key request or retry")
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
			case "cross project":
				email = "fixture@foreign-project.iam.gserviceaccount.com"
			}
			err := c.verifyBackupWriterKeys(ctx, common, email)
			valid := fault == "omitted empty" || fault == "explicit empty"
			if (err == nil) != valid || (err != nil && strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("unknown key state accepted or leaked", err)
			}
			if (fault == "principal" || fault == "project number" || fault == "canceled" || fault == "cross project") && calls != 0 {
				t.Fatal("invalid key target dispatched")
			}
		})
	}
}

func TestBackupWriterKeysRefreshesKeyAbsence(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "google"}[native], func(t *testing.T) {
			email := backupTransferFixture(t).DR.Writer.Email
			key := `[{"name":"projects/example-project/serviceAccounts/fixture/keys/key","keyType":"USER_MANAGED"}]`
			var c *ReadClient
			calls := 0
			if native {
				c = inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					raw := `{}`
					if calls > 1 {
						raw = `{"keys":` + key + `}`
					}
					return inheritedRoleHTTPResponse(req, raw, 200), nil
				}))
			} else {
				var sdk string
				c, sdk = testReadClient(t, "valid", 30*time.Second)
				legacyTransport(c)
				if e := os.Mkdir(filepath.Join(sdk, "responses"), 0700); e != nil {
					t.Fatal(e)
				}
				scriptResponseSequence(t, sdk, "iam_service-accounts_keys_list", "[]", key)
			}
			c.reuseIdentities()
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if e := c.verifyBackupWriterKeys(context.Background(), common, email); e != nil {
				t.Fatal(e)
			}
			if e := c.verifyBackupWriterKeys(context.Background(), common, email); e == nil {
				t.Fatal("new key hidden by cached absence")
			}
			if native && calls != 2 {
				t.Fatal("key absence not refreshed")
			}
		})
	}
}

func TestGoogleBackupWriterKeysInstalled(t *testing.T) {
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
				t.Fatal("writer identity check", e)
			}
			if e := c.verifyBackupWriterKeys(ctx, common, email); e != nil {
				t.Fatal("writer key check", e)
			}
		}
		return
	}
	t.Fatal("no scoped account available")
}
