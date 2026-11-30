// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func TestGoogleIAMAccountPolicyPreservesVersionsAndLimit(t *testing.T) {
	for _, raw := range []string{googleConditionalPolicy, `{"etag":"AQAB","version":1}`, `{"etag":"AQAB"}`, strings.Repeat(" ", 300<<10) + googleConditionalPolicy} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		calls := accountPolicyResponses(t, r, []string{raw, raw}, nil)
		c := &IAMClient{googleIdentity: r, commandTimeout: time.Second}
		common := commandContext{account: "operator@example.com", project: testProject}
		expected, err := iamParseProviderPolicy([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			observed, err := c.readServiceAccountPolicy(context.Background(), common, googleIAMAccountEmail)
			if err != nil || !reflect.DeepEqual(observed, expected) || *calls != i+1 {
				t.Fatal("policy changed or reused", err)
			}
		}
	}
}

func TestGoogleIAMAccountPolicyRejectsBeforeMutation(t *testing.T) {
	for _, fault := range []string{"unknown", "duplicate", "missing etag", "downgrade", "invalid version", "missing version", "empty bindings array", "empty members", "null", "oversize", "unauthorized", "redirect", "forbidden", "absent", "quota", "transient", "identity", "canceled", "deadline", "unapproved"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)
			sim.accounts[googleIAMAccountEmail] = "123456789012345678901"
			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			common := commandContext{account: testHumanAccount, project: testProject}
			base := c.googleIdentity.base
			calls := 0
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if fault == "identity" && req.URL.Host == "www.googleapis.com" {
					return inheritedRoleHTTPResponse(req, `{"email":"foreign@example.com","verified_email":true}`, 200), nil
				}
				if req.URL.Host != "iam.googleapis.com" || !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
					return base.RoundTrip(req)
				}
				calls++
				raw, code := googleConditionalPolicy, 200
				switch fault {
				case "unknown":
					raw = `{"future":true,` + raw[1:]
				case "duplicate":
					raw = `{"etag":"different",` + raw[1:]
				case "missing etag":
					raw = strings.Replace(raw, `"AQAB"`, `""`, 1)
				case "downgrade":
					raw = strings.Replace(raw, `"version":3`, `"version":1`, 1)
				case "invalid version":
					raw = strings.Replace(raw, `"version":3`, `"version":2`, 1)
				case "missing version":
					raw = strings.Replace(raw, `"version":3,`, "", 1)
				case "empty bindings array":
					raw = `{"etag":"AQAB","bindings":[]}`
				case "empty members":
					raw = strings.Replace(raw, `["user:reader@example.invalid"]`, `[]`, 1)
				case "null":
					raw = "null"
				case "oversize":
					raw = strings.Repeat(" ", iamStdoutLimit+1)
				case "unauthorized":
					code = 401
				case "redirect":
					code = 302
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
			authorize := func() error { return nil }
			if fault == "unapproved" {
				authorize = func() error { return iamError(IAMFailureAuthorization, "approval") }
			}
			_, err := c.applyPolicy(ctx, common, c.serviceAccountPolicyReader(common, googleIAMAccountEmail), func(path string) iamCommand {
				return iamServiceAccountPolicySetArguments(common, googleIAMAccountEmail, path)
			}, "policy-fixture", googleIAMAccountPolicySpecs(t), authorize)
			if err == nil || sim.mutations != 0 || calls > 1 || strings.Contains(err.Error(), "sensitive") || sim.countCalls("iam service-accounts get-iam-policy") != 0 {
				t.Fatal("invalid policy allowed mutation,replayed or leaked", err, calls)
			}
			if (fault == "identity" || fault == "canceled") && calls != 0 {
				t.Fatal("read before identity validation")
			}
		})
	}
}

func TestGoogleIAMAccountPolicyFreshReconciliation(t *testing.T) {
	for _, fault := range []string{"success", "conflict", "ambiguous", "unchanged failure", "readback failure", "readback drift", "malformed response", "canceled after mutation"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)
			sim.accounts[googleIAMAccountEmail] = "123456789012345678901"
			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			common := commandContext{account: testHumanAccount, project: testProject}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "malformed response" || fault == "canceled after mutation" {
				setIAMRunner(t, c, iamInterceptRunner{inner: sim, after: func(request runner.Request, result runner.Result) {
					if strings.HasPrefix(strings.Join(request.Arguments, " "), "iam service-accounts set-iam-policy") {
						if fault == "malformed response" {
							result.Stdout[0] = '!'
						} else {
							cancel()
						}
					}
				}})
			}
			foreign := iamPolicyBindingDocument{Role: "roles/viewer", Members: []string{"user:foreign@example.invalid"}, Condition: &IAMCondition{Expression: "resource.name == 'fictional'", Title: "foreign", Description: "must survive"}}
			sim.bumpPolicy(googleIAMAccountEmail, []iamPolicyBindingDocument{foreign})
			base := c.googleIdentity.base
			calls := 0
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "iam.googleapis.com" && strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
					calls++
					if calls == 2 && fault == "readback failure" {
						return inheritedRoleHTTPResponse(req, `{}`, 503), nil
					}
					if calls == 2 && fault == "readback drift" {
						sim.bumpPolicy(googleIAMAccountEmail, sim.policy(googleIAMAccountEmail).bindings)
					}
				}
				return base.RoundTrip(req)
			})
			if fault == "conflict" {
				sim.conflictOnce = true
			}
			if fault == "ambiguous" {
				sim.failAfterMutation = "iam service-accounts set-iam-policy"
			}
			if fault == "unchanged failure" {
				sim.failCommand = "iam service-accounts set-iam-policy"
			}
			specs := googleIAMAccountPolicySpecs(t)
			added, err := c.applyPolicy(ctx, common, c.serviceAccountPolicyReader(common, googleIAMAccountEmail), func(path string) iamCommand {
				return iamServiceAccountPolicySetArguments(common, googleIAMAccountEmail, path)
			}, "policy-fixture", specs, func() error { return nil })
			expectedCalls, expectedMutations := 2, 1
			if fault == "conflict" {
				expectedCalls, expectedMutations = 4, 2
			}
			if fault == "unchanged failure" {
				expectedMutations = 0
			}
			if fault == "canceled after mutation" {
				expectedCalls = 1
			}
			if calls != expectedCalls || sim.mutations != expectedMutations || sim.countCalls("iam service-accounts get-iam-policy") != 0 {
				t.Fatal("reconciliation dispatch changed", calls, sim.mutations)
			}
			if fault != "success" && fault != "conflict" && fault != "malformed response" {
				if err == nil || len(added) != 0 {
					t.Fatal("uncertain mutation claimed", err)
				}
				return
			}
			if err != nil || len(added) != len(specs) {
				t.Fatal("convergence failed", err)
			}
			removed, err := c.removePolicyBindings(context.Background(), c.serviceAccountPolicyReader(common, googleIAMAccountEmail), func(path string) iamCommand {
				return iamServiceAccountPolicySetArguments(common, googleIAMAccountEmail, path)
			}, "rollback-fixture", added, func() error { return nil })
			if err != nil || len(removed) != len(specs) || calls != expectedCalls+2 || !reflect.DeepEqual(sim.policy(googleIAMAccountEmail).bindings, []iamPolicyBindingDocument{foreign}) {
				t.Fatal("rollback changed unrelated conditional binding", err)
			}
		})
	}
}

func TestGoogleIAMAccountPolicyInstalled(t *testing.T) {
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
	for email := range accounts {
		if selected := os.Getenv("CTRLDB_TEST_GOOGLE_SERVICE_ACCOUNT"); selected != "" && email != selected {
			continue
		}
		if !strings.HasPrefix(email, "ctrldb-") || !strings.HasSuffix(email, "@"+common.project+".iam.gserviceaccount.com") {
			continue
		}
		first, err := c.readServiceAccountPolicy(ctx, common, email)
		if err != nil {
			t.Fatal("live account policy failed", err)
		}
		second, err := c.readServiceAccountPolicy(ctx, common, email)
		if err != nil || !reflect.DeepEqual(first, second) {
			t.Fatal("live policy changed", err)
		}
		return
	}
	t.Fatal("no scoped CtrlDB account available for policy verification")
}

func TestGoogleIAMAccountPolicyT8RequiresFreshEvidence(t *testing.T) {
	for _, fault := range []string{"drift", "unavailable"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)

			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			desired := testDesired(t)
			email := desired.Principals.ServiceAccounts()[0].Email
			if _, err := c.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired); err != nil {
				t.Fatal(err)
			}
			before := sim.mutations
			if _, err := c.observeT8IdentityState(context.Background(), desired); err != nil {
				t.Fatal("initial T8 policy failed", err)
			}
			if fault == "unavailable" {
				sim.failCommand = "iam service-accounts get-iam-policy"
			} else {
				bindings := append([]iamPolicyBindingDocument(nil), sim.policy(email).bindings...)
				bindings = append(bindings, iamPolicyBindingDocument{Role: "roles/owner", Members: []string{desired.Principals.ServiceAccounts()[0].Member}})
				sim.bumpPolicy(email, bindings)
			}
			if _, err := c.observeT8IdentityState(context.Background(), desired); err == nil {
				t.Fatal("T8 accepted stale policy")
			}
			if sim.mutations != before || sim.countCalls("iam service-accounts get-iam-policy") != 0 {
				t.Fatal("T8 mutated or dispatched legacy policy read")
			}
		})
	}
}

func googleIAMAccountPolicySpecs(t *testing.T) []IAMBindingSpec {
	t.Helper()
	desired := testDesired(t)
	specs := iamBindingsForResource(desired.ServiceAccountBindings, desired.Principals.ServiceAccounts()[0].Email)
	for i := range specs {
		specs[i].Resource = googleIAMAccountEmail
	}
	return specs
}

func accountPolicyResponses(t *testing.T, r *googleIdentityReader, pages []string, codes []int) *int {
	t.Helper()
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "iam.googleapis.com" || !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		if req.Method != "POST" || req.URL.Path != "/v1/projects/example-project/serviceAccounts/"+googleIAMAccountEmail+":getIamPolicy" || req.URL.Query().Get("options.requestedPolicyVersion") != "3" || req.URL.Query().Get("fields") != googleIAMAccountPolicyProjection || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
			t.Fatal("unbound account policy read")
		}
		if i >= len(pages) {
			t.Fatal("unexpected replay")
		}
		code := 200
		if i < len(codes) {
			code = codes[i]
		}
		return inheritedRoleHTTPResponse(req, pages[i], code), nil
	})
	return calls
}

func TestGoogleIAMAccountPolicyRejectsMutationAndRetarget(t *testing.T) {
	target := googleIAMAccountTarget{Identity: googleIdentityTarget{Account: testHumanAccount, Project: testProject}, Email: googleIAMAccountEmail}
	for _, fault := range []string{"project", "email", "method", "path", "host", "fields", "version", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			candidate := target
			req, _ := http.NewRequest("POST", "https://iam.googleapis.com/v1/"+target.name()+":getIamPolicy?alt=json&prettyPrint=false&options.requestedPolicyVersion=3&fields="+googleIAMAccountPolicyProjection, nil)
			switch fault {
			case "project":
				candidate.Identity.Project = "-"
			case "email":
				candidate.Email = "fixture@foreign-project.iam.gserviceaccount.com"
			case "method":
				req.Method = "DELETE"
			case "path":
				req.URL.Path = strings.Replace(req.URL.Path, ":getIamPolicy", ":setIamPolicy", 1)
			case "host":
				req.URL.Host = "other.googleapis.com"
			case "fields":
				req.URL.RawQuery += "&fields=auditConfigs"
			case "version":
				req.URL.RawQuery += "&options.requestedPolicyVersion=1"
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{"policy":{}}`))
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			}
			transport := &googleIAMAccountPolicyHTTP{target: candidate, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("unexpected capability dispatched")
				return nil, nil
			})}
			if response, err := transport.RoundTrip(req); err == nil || response != nil {
				t.Fatal("unsafe transport accepted")
			}
		})
	}
}
