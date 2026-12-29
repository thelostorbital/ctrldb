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

func TestGoogleIAMRolesCompleteFreshLists(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	first := `{"roles":[` + googleRoleItem("Existing.Reader") + `],"nextPageToken":"second"}`
	last := `{"roles":[` + googleRoleItem("Retired_Writer") + `]}`
	calls := rolePagesFixture(t, r, []string{first, last, first, last}, nil)
	c := &IAMClient{googleIdentity: r, commandTimeout: time.Second}
	common := commandContext{account: "operator@example.com", project: "example-project"}
	want := map[string]bool{"projects/example-project/roles/Existing.Reader": false, "projects/example-project/roles/Retired_Writer": true}
	for i := 0; i < 2; i++ {
		got, err := c.listRoles(context.Background(), common)
		if err != nil || !reflect.DeepEqual(got, want) || *calls != (i+1)*2 {
			t.Fatal("incomplete or reused list", err, *calls)
		}
	}
}

func TestGoogleIAMRolesPreservesApplyRollbackRecords(t *testing.T) {
	var expectedApply, expectedRollback []byte
	for _, official := range []bool{false, true} {
		sim := newIAMSimulator(t)
		// Include a pre-existing revision that must be restored, as well as roles
		// created by this operation that must be proven deleted independently.
		sim.roles[IAMTestOperatorRoleID] = iamSimulatedRole{document: iamRoleDocument{Title: "prior", Description: "prior", Stage: "GA", IncludedPermissions: []string{"compute.instances.get"}}, etag: 4}
		c := testIAMClient(t, sim)
		lists := 0
		if official {
			connectGoogleIAMRole(t, c, sim)
			base := c.googleIdentity.base
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodGet && req.URL.Host == "iam.googleapis.com" && strings.HasSuffix(req.URL.Path, "/roles") {
					lists++
				}
				return base.RoundTrip(req)
			})
		}
		record, err := c.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), testDesired(t))
		if err != nil {
			t.Fatal(err)
		}
		rollback, err := c.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), testDesired(t), record)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(record)
		b, _ := json.Marshal(rollback)
		if !official {
			expectedApply, expectedRollback = a, b
			continue
		}
		if string(a) != string(expectedApply) || string(b) != string(expectedRollback) {
			t.Fatal("canonical apply/rollback records changed")
		}
		if lists != 1+len(record.CreatedRoles) || sim.countCalls("iam roles list") != 0 || sim.countCalls("iam roles describe") != 0 {
			t.Fatal("missing fresh list or legacy dispatch", lists)
		}
	}
}

func TestGoogleIAMRolesRejectsFailedAdmissionWithoutMutation(t *testing.T) {
	for _, fault := range []string{"deleted", "denied", "partial", "duplicate", "identity", "canceled", "deadline", "unapproved"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)
			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			base := c.googleIdentity.base
			pages := 0
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if fault == "identity" && req.URL.Host == "www.googleapis.com" {
					return inheritedRoleHTTPResponse(req, `{"email":"foreign@example.com","verified_email":true}`, 200), nil
				}
				if req.URL.Host != "iam.googleapis.com" || !strings.HasSuffix(req.URL.Path, "/roles") {
					return base.RoundTrip(req)
				}
				pages++
				raw, code := `{}`, 200
				switch fault {
				case "deleted":
					raw = `{"roles":[{"name":"projects/example-project/roles/` + IAMTestOperatorRoleID + `","deleted":true}]}`
				case "denied":
					code = 403
				case "partial":
					if pages == 1 {
						raw = `{"roles":[],"nextPageToken":"second"}`
					} else {
						code = 503
					}
				case "duplicate":
					raw = `{"roles":[` + googleRoleItem("Existing.Reader") + `,` + googleRoleItem("Existing.Reader") + `]}`
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			})
			common := commandContext{account: testHumanAccount, project: testProject}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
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
			if err := c.applyRoles(ctx, common, testDesired(t), &record, authorize); err == nil || sim.mutations != 0 {
				t.Fatal("invalid list/approval allowed mutation", err, sim.mutations)
			}
			if pages > 2 || ((fault == "identity" || fault == "canceled") && pages != 0) {
				t.Fatal("unverified identity/retry", pages)
			}
		})
	}
}

func TestGoogleIAMRolesRollbackRequiresDeletedListReadback(t *testing.T) {
	sim := newIAMSimulator(t)
	c := testIAMClient(t, sim)
	connectGoogleIAMRole(t, c, sim)
	record, err := c.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), testDesired(t))
	if err != nil {
		t.Fatal(err)
	}
	base := c.googleIdentity.base
	c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "iam.googleapis.com" && strings.HasSuffix(req.URL.Path, "/roles") {
			return inheritedRoleHTTPResponse(req, `{"roles":[]}`, 200), nil
		}
		return base.RoundTrip(req)
	})
	result, err := c.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), testDesired(t), record)
	if err == nil || len(result.DeletedRoles) != 0 || sim.countCalls("iam roles delete") != 1 {
		t.Fatal("unconfirmed deletion accepted or replayed", err)
	}
}

func TestGoogleIAMRolesInstalled(t *testing.T) {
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
	first, err := c.listRoles(ctx, common)
	if err != nil {
		t.Fatal("live role list failed", err)
	}
	second, err := c.listRoles(ctx, common)
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatal("live role list changed", err)
	}
}
