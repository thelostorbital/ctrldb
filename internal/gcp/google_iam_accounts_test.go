// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGoogleIAMAccountsFreshNumericPagination(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	first := `{"accounts":[` + googleServiceAccountItem("fixture@example-project.iam.gserviceaccount.com") + `],"nextPageToken":"second"}`
	last := `{"accounts":[` + googleServiceAccountItem("123456789-compute@developer.gserviceaccount.com") + `]}`
	calls := serviceAccountPagesFixture(t, r, []string{first, last, first, last}, nil)
	c := &IAMClient{googleIdentity: r, commandTimeout: time.Second}
	common := commandContext{account: "operator@example.com", project: "example-project"}
	want := map[string]string{"fixture@example-project.iam.gserviceaccount.com": "123456789012345678901", "123456789-compute@developer.gserviceaccount.com": "223456789012345678901"}
	for i := 0; i < 2; i++ {
		got, err := c.listServiceAccounts(context.Background(), common)
		if err != nil || !reflect.DeepEqual(got, want) || *calls != (i+1)*2 {
			t.Fatal("numeric inventory incomplete or reused", err, *calls)
		}
	}
}

func TestGoogleIAMAccountsPreservesApplyT8Rollback(t *testing.T) {
	var expectedApply, expectedT8, expectedRollback []byte
	for _, official := range []bool{false, true} {
		sim := newIAMSimulator(t)
		c := testIAMClient(t, sim)
		if official {
			connectGoogleIAMRole(t, c, sim)
		}
		desired := testDesired(t)
		record, err := c.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
		if err != nil {
			t.Fatal(err)
		}
		state, err := c.observeT8IdentityState(context.Background(), desired)
		if err != nil {
			t.Fatal(err)
		}
		rollback, err := c.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(record)
		b, _ := json.Marshal(state)
		d, _ := json.Marshal(rollback)
		if !official {
			expectedApply, expectedT8, expectedRollback = a, b, d
			continue
		}
		if string(a) != string(expectedApply) || string(b) != string(expectedT8) || string(d) != string(expectedRollback) {
			t.Fatal("canonical identity records changed")
		}
		if sim.countCalls("iam service-accounts list") != 0 {
			t.Fatal("legacy account inventory dispatched")
		}
	}
}

func TestGoogleIAMAccountsFailedAdmissionDoesNotMutate(t *testing.T) {
	for _, fault := range []string{"duplicate ID", "foreign project", "replaced ID", "partial", "denied", "identity", "canceled", "deadline", "unapproved"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)
			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			desired := testDesired(t)
			email := desired.Principals.ServiceAccounts()[0].Email
			sim.accounts[email] = "100000000000000000001"
			base := c.googleIdentity.base
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if fault == "identity" && req.URL.Host == "www.googleapis.com" {
					return inheritedRoleHTTPResponse(req, `{"email":"foreign@example.com","verified_email":true}`, 200), nil
				}
				if req.URL.Host != "iam.googleapis.com" || !strings.HasSuffix(req.URL.Path, "/serviceAccounts") {
					return base.RoundTrip(req)
				}
				calls++
				raw, code := `{}`, 200
				switch fault {
				case "duplicate ID":
					raw = `{"accounts":[` + googleServiceAccountItem(email) + `,` + googleServiceAccountItem("other@example-project.iam.gserviceaccount.com") + `]}`
				case "foreign project":
					raw = strings.ReplaceAll(`{"accounts":[`+googleServiceAccountItem(email)+`]}`, "example-project", "foreign-project")
				case "replaced ID":
					raw = `{"accounts":[` + googleServiceAccountItem(email) + `]}`
				case "partial":
					if calls == 1 {
						raw = `{"accounts":[],"nextPageToken":"second"}`
					} else {
						code = 503
					}
				case "denied":
					code = 403
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			})
			if fault == "canceled" {
				cancel()
			}
			if fault == "deadline" {
				c.commandTimeout = 50 * time.Millisecond
			}
			record := IAMIdentitiesRecord{OperationID: testOperationID, StepID: "t5-identities", Attempt: 1}
			authorize := func() error { return nil }
			if fault == "unapproved" {
				authorize = func() error { return iamError(IAMFailureAuthorization, "approval") }
			}
			common := commandContext{account: testHumanAccount, project: testProject}
			if err := c.applyServiceAccounts(ctx, common, desired, &record, authorize); err == nil || sim.mutations != 0 {
				t.Fatal("invalid inventory/approval allowed mutation", err, sim.mutations)
			}
			if calls > 2 || ((fault == "identity" || fault == "canceled") && calls != 0) {
				t.Fatal("unexpected inventory replay", calls)
			}
		})
	}
}

func TestGoogleIAMAccountsDeletionPollsOriginalNumericID(t *testing.T) {
	const email = "fixture@example-project.iam.gserviceaccount.com"
	const original = "123456789012345678901"
	for _, fault := range []string{"replacement", "unavailable", "canceled", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "iam.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" {
					t.Fatal("deletion verification gained mutation capability")
				}
				raw := `{"accounts":[` + googleServiceAccountItem(email) + `]}`
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if fault == "canceled" {
					cancel()
				}
				if calls == 2 {
					if fault == "unavailable" {
						return inheritedRoleHTTPResponse(req, `{}`, 503), nil
					}
					raw = strings.ReplaceAll(raw, original, "223456789012345678901")
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			})
			c := &IAMClient{googleIdentity: r, commandTimeout: time.Second}
			if fault == "deadline" {
				c.commandTimeout = 50 * time.Millisecond
			}
			err := c.verifyServiceAccountDeletion(ctx, commandContext{account: "operator@example.com", project: "example-project"}, original)
			if fault == "replacement" {
				if err != nil || calls != 2 {
					t.Fatal("same-name replacement confused numeric absence", err, calls)
				}
			} else if err == nil || calls > 2 {
				t.Fatal("failed inventory accepted or retried", err, calls)
			}
		})
	}
}

func TestGoogleIAMAccountsInstalled(t *testing.T) {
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
	first, err := c.listServiceAccounts(ctx, common)
	if err != nil {
		t.Fatal("live account list failed", err)
	}
	second, err := c.listServiceAccounts(ctx, common)
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatal("live numeric inventory changed", err)
	}
}
