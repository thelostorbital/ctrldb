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

const googleIAMSubnetName = "fictional-subnet"
const googleIAMSubnetRegion = "us-central1"
const googleIAMSubnetKey = "subnetwork:" + googleIAMSubnetRegion + "/" + googleIAMSubnetName

func TestGoogleIAMSubnetPolicyPreservesVersionsAndLimit(t *testing.T) {
	for _, raw := range []string{googleConditionalPolicy, `{"etag":"AQAB","version":1}`, `{"etag":"AQAB"}`, strings.Repeat(" ", 300<<10) + googleConditionalPolicy} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		calls := subnetPolicyResponses(t, r, []string{raw, raw}, nil)
		c := &IAMClient{googleIdentity: r, commandTimeout: time.Second}
		common := commandContext{account: "operator@example.com", project: testProject}
		expected, err := iamParseProviderPolicy([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			observed, err := c.readSubnetPolicy(context.Background(), common, googleIAMSubnetName, googleIAMSubnetRegion)
			if err != nil || !reflect.DeepEqual(observed, expected) || *calls != i+1 {
				t.Fatal("policy changed or reused", err)
			}
		}
	}
}

func TestGoogleIAMSubnetPolicyRejectsBeforeMutation(t *testing.T) {
	for _, fault := range []string{"unknown", "duplicate", "missing etag", "downgrade", "invalid version", "missing version", "empty bindings array", "empty members", "null", "oversize", "unauthorized", "redirect", "forbidden", "absent", "quota", "transient", "identity", "canceled", "deadline", "unapproved"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)

			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			common := commandContext{account: testHumanAccount, project: testProject}
			base := c.googleIdentity.base
			calls := 0
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if fault == "identity" && req.URL.Host == "www.googleapis.com" {
					return inheritedRoleHTTPResponse(req, `{"email":"foreign@example.com","verified_email":true}`, 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" || !strings.HasSuffix(req.URL.Path, "/getIamPolicy") {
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
			_, err := c.applyPolicy(ctx, common, c.subnetPolicyReader(common, googleIAMSubnetName, googleIAMSubnetRegion), func(path string) iamCommand {
				return iamSubnetworkPolicySetArguments(common, googleIAMSubnetName, googleIAMSubnetRegion, path)
			}, "policy-fixture", googleIAMSubnetPolicySpecs(t), authorize)
			if err == nil || sim.mutations != 0 || calls > 1 || strings.Contains(err.Error(), "sensitive") || sim.countCalls("compute networks subnets get-iam-policy") != 0 {
				t.Fatal("invalid policy allowed mutation,replayed or leaked", err, calls)
			}
			if (fault == "identity" || fault == "canceled") && calls != 0 {
				t.Fatal("read before identity validation")
			}
		})
	}
}

func TestGoogleIAMSubnetPolicyFreshReconciliation(t *testing.T) {
	for _, fault := range []string{"success", "conflict", "ambiguous", "unchanged failure", "readback failure", "readback drift", "malformed response", "canceled after mutation"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)

			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			common := commandContext{account: testHumanAccount, project: testProject}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "malformed response" || fault == "canceled after mutation" {
				setIAMRunner(t, c, iamInterceptRunner{inner: sim, after: func(request runner.Request, result runner.Result) {
					if strings.HasPrefix(strings.Join(request.Arguments, " "), "compute networks subnets set-iam-policy") {
						if fault == "malformed response" {
							result.Stdout[0] = '!'
						} else {
							cancel()
						}
					}
				}})
			}
			foreign := iamPolicyBindingDocument{Role: "roles/viewer", Members: []string{"user:foreign@example.invalid"}, Condition: &IAMCondition{Expression: "resource.name == 'fictional'", Title: "foreign", Description: "must survive"}}
			sim.bumpPolicy(googleIAMSubnetKey, []iamPolicyBindingDocument{foreign})
			base := c.googleIdentity.base
			calls := 0
			c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "compute.googleapis.com" && strings.HasSuffix(req.URL.Path, "/getIamPolicy") {
					calls++
					if calls == 2 && fault == "readback failure" {
						return inheritedRoleHTTPResponse(req, `{}`, 503), nil
					}
					if calls == 2 && fault == "readback drift" {
						sim.bumpPolicy(googleIAMSubnetKey, sim.policy(googleIAMSubnetKey).bindings)
					}
				}
				return base.RoundTrip(req)
			})
			if fault == "conflict" {
				sim.conflictOnce = true
			}
			if fault == "ambiguous" {
				sim.failAfterMutation = "compute networks subnets set-iam-policy"
			}
			if fault == "unchanged failure" {
				sim.failCommand = "compute networks subnets set-iam-policy"
			}
			specs := googleIAMSubnetPolicySpecs(t)
			added, err := c.applyPolicy(ctx, common, c.subnetPolicyReader(common, googleIAMSubnetName, googleIAMSubnetRegion), func(path string) iamCommand {
				return iamSubnetworkPolicySetArguments(common, googleIAMSubnetName, googleIAMSubnetRegion, path)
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
			if calls != expectedCalls || sim.mutations != expectedMutations || sim.countCalls("compute networks subnets get-iam-policy") != 0 {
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
			removed, err := c.removePolicyBindings(context.Background(), c.subnetPolicyReader(common, googleIAMSubnetName, googleIAMSubnetRegion), func(path string) iamCommand {
				return iamSubnetworkPolicySetArguments(common, googleIAMSubnetName, googleIAMSubnetRegion, path)
			}, "rollback-fixture", added, func() error { return nil })
			if err != nil || len(removed) != len(specs) || calls != expectedCalls+2 || !reflect.DeepEqual(sim.policy(googleIAMSubnetKey).bindings, []iamPolicyBindingDocument{foreign}) {
				t.Fatal("rollback changed unrelated conditional binding", err)
			}
		})
	}
}

func TestGoogleIAMSubnetPolicyInstalled(t *testing.T) {
	if os.Getenv("CTRLDB_TEST_GOOGLE_ADC") == "" || os.Getenv("CTRLDB_TEST_GOOGLE_SUBNET") == "" {
		t.Skip("explicit scoped subnet required")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if common.projectNumber == "" {
		t.Fatal("project identity required")
	}
	c := &IAMClient{googleIdentity: newGoogleIdentityReader(os.Getenv("CTRLDB_TEST_GOOGLE_ADC")), commandTimeout: iamMaxCommandTimeout}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	first, e := c.readSubnetPolicy(ctx, common, os.Getenv("CTRLDB_TEST_GOOGLE_SUBNET"), os.Getenv("CTRLDB_TEST_GOOGLE_REGION"))
	if e != nil {
		t.Fatal("live subnet policy", e)
	}
	second, e := c.readSubnetPolicy(ctx, common, os.Getenv("CTRLDB_TEST_GOOGLE_SUBNET"), os.Getenv("CTRLDB_TEST_GOOGLE_REGION"))
	if e != nil || !reflect.DeepEqual(first, second) {
		t.Fatal("live subnet policy changed", e)
	}
}

func googleIAMSubnetPolicySpecs(t *testing.T) []IAMBindingSpec {
	t.Helper()
	desired := testDesired(t)
	specs := append([]IAMBindingSpec(nil), desired.SubnetBindings...)
	for i := range specs {
		specs[i].Resource = googleIAMSubnetName
	}
	return specs
}

func subnetPolicyResponses(t *testing.T, r *googleIdentityReader, pages []string, codes []int) *int {
	t.Helper()
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" || !strings.HasSuffix(req.URL.Path, "/getIamPolicy") {
			return base.RoundTrip(req)
		}
		i := *calls
		*calls++
		if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/"+googleIAMSubnetRegion+"/subnetworks/"+googleIAMSubnetName+"/getIamPolicy" || req.URL.RawQuery != "fields=bindings%2Cetag%2Cversion" || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
			t.Fatal("unbound subnet policy read")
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

func TestGoogleIAMSubnetPolicyRejectsMutationAndRetarget(t *testing.T) {
	target := googleIAMSubnetTarget{Identity: googleIdentityTarget{Account: testHumanAccount, Project: testProject}, Subnet: googleIAMSubnetName, Region: googleIAMSubnetRegion}
	for _, fault := range []string{"project", "subnet", "region", "method", "path", "host", "fields", "version", "body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			candidate := target
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "project":
				candidate.Identity.Project = "-"
			case "subnet":
				candidate.Subnet = "../foreign"
			case "region":
				candidate.Region = "../foreign"
			case "method":
				req.Method = "POST"
			case "path":
				req.URL.Path = strings.Replace(req.URL.Path, "getIamPolicy", "setIamPolicy", 1)
			case "host":
				req.URL.Host = "other.googleapis.com"
			case "fields":
				req.URL.RawQuery = "fields=auditConfigs"
			case "version":
				req.URL.RawQuery = "optionsRequestedPolicyVersion=3"
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			}
			transport := &googleIAMSubnetPolicyHTTP{target: candidate, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected capability"); return nil, nil })}
			if response, e := transport.RoundTrip(req); e == nil || response != nil {
				t.Fatal("unsafe request accepted")
			}
		})
	}
}

func TestGoogleIAMSubnetPolicyT8RequiresFreshEvidence(t *testing.T) {
	for _, fault := range []string{"drift", "unavailable"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)
			c := testIAMClient(t, sim)
			connectGoogleIAMRole(t, c, sim)
			desired := testDesired(t)
			key := "subnetwork:" + desired.configuration.Region() + "/" + desired.configuration.Subnet()
			if _, err := c.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired); err != nil {
				t.Fatal(err)
			}
			before := sim.mutations
			if _, err := c.observeT8IdentityState(context.Background(), desired); err != nil {
				t.Fatal("initial T8 policy failed", err)
			}
			if fault == "unavailable" {
				sim.failCommand = "compute networks subnets get-iam-policy"
			} else {
				bindings := append([]iamPolicyBindingDocument(nil), sim.policy(key).bindings...)
				bindings = append(bindings, iamPolicyBindingDocument{Role: "roles/owner", Members: []string{desired.Principals.ServiceAccounts()[0].Member}})
				sim.bumpPolicy(key, bindings)
			}
			if _, err := c.observeT8IdentityState(context.Background(), desired); err == nil {
				t.Fatal("T8 accepted stale policy")
			}
			if sim.mutations != before || sim.countCalls("compute networks subnets get-iam-policy") != 0 {
				t.Fatal("T8 mutated or dispatched legacy policy read")
			}
		})
	}
}
