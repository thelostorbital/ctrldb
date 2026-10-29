// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleNetworkSubnetRangesCompleteComparison(t *testing.T) {
	for _, fault := range []string{"none", "changed secondary", "missing", "denied", "late denied", "malformed", "partial", "case", "identity drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentSubnet), networkTarget(t)
			primary := observation.SubnetRange{Name: "shared-services", Project: networkTestProject, Region: "us-east1", CIDR: "fd20::/64", ProviderID: computeBase + "regions/us-east1/subnetworks/shared-services"}
			secondary := primary
			secondary.CIDR = "10.60.0.0/24"
			secondary.Secondary = true
			target.Preflight = networkPreflight(t, []observation.SubnetRange{primary, secondary})
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/aggregated/subnetworks" || req.URL.Query().Get("filter") != "" || req.URL.Query().Get("fields") != googleSubnetsProjection {
					t.Fatal("incomplete inventory capability")
				}
				body := `{"items":{"regions/us-east1":{"subnetworks":[{"name":"shared-services","region":"` + computeBase + `regions/us-east1","selfLink":"` + primary.ProviderID + `","ipCidrRange":"fd20::/64","secondaryIpRanges":[{"ipCidrRange":"10.60.0.0/24"}]}]}}}`
				status := 200
				switch fault {
				case "changed secondary":
					body = strings.ReplaceAll(body, "10.60.0.0/24", "10.61.0.0/24")
				case "missing":
					body = `{"items":{}}`
				case "denied":
					body = `{}`
					status = 403
				case "late denied":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						body = `{}`
						status = 403
					}
				case "malformed":
					body = `{"items":null}`
				case "partial":
					body = `{"unreachables":["us-east1"]}`
				case "case":
					body = strings.ReplaceAll(body, "secondaryIpRanges", "SecondaryIpRanges")
				case "cancel":
					cancel()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			err = c.requireCurrentSubnetRanges(ctx, resources[0], target.Preflight)
			wantCalls := 1
			if fault == "late denied" {
				wantCalls = 2
			}
			if fault == "none" {
				if err != nil {
					t.Fatal("sealed canonical ranges rejected", err)
				}
				if err = c.requireCurrentSubnetRanges(ctx, resources[0], target.Preflight); err != nil {
					t.Fatal(err)
				}
				wantCalls = 2
			} else {
				kind := NetworkFailureAuthorization
				switch fault {
				case "denied", "late denied", "identity drift", "cancel":
					kind = NetworkFailureProcess
				case "malformed", "partial", "case":
					kind = NetworkFailureSchema
				}
				assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
			}
			if calls != wantCalls || len(fake.calls) != 0 {
				t.Fatal("range read cached, retried or used legacy", calls)
			}
		})
	}
}

func TestGoogleNetworkSubnetRangesFreshBeforeCreate(t *testing.T) {
	for _, fault := range []string{"first drift", "second drift", "second denied", "second cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentSubnet), networkTarget(t)
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, reads := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				switch {
				case strings.HasSuffix(req.URL.Path, "/aggregated/subnetworks"):
					reads++
					if reads == 1 && fault != "first drift" {
						return inheritedRoleHTTPResponse(req, `{"items":{}}`, 200), nil
					}
					if fault == "second denied" {
						return inheritedRoleHTTPResponse(req, `{}`, 403), nil
					}
					if fault == "second cancel" {
						cancel()
						return nil, req.Context().Err()
					}
					return inheritedRoleHTTPResponse(req, `{"items":{"regions/us-east1":{"subnetworks":[{"name":"new-subnet","region":"`+computeBase+`regions/us-east1","selfLink":"`+computeBase+`regions/us-east1/subnetworks/new-subnet","ipCidrRange":"10.60.0.0/24"}]}}}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/subnetworks"), strings.HasSuffix(req.URL.Path, "/operations"):
					return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/routes"):
					return inheritedRoleHTTPResponse(req, `{"items":`+networkRoutesFixture()+`}`, 200), nil
				default:
					t.Fatal("unexpected capability")
					return nil, nil
				}
			})
			result, err := c.ApplyStep(ctx, networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			kind := NetworkFailureAuthorization
			if fault == "second denied" || fault == "second cancel" {
				kind = NetworkFailureProcess
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
			wantReads := 2
			if fault == "first drift" {
				wantReads = 1
			}
			if reads != wantReads || len(fake.calls) != 0 || len(result.Created) != 0 {
				t.Fatal("range drift reached mutation or stale read", reads)
			}
		})
	}
}

func TestGoogleNetworkSubnetRangesPreserveReadClientFailure(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, _ := googleSnapshotClientFixture(t, r)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		return inheritedRoleHTTPResponse(req, `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403), nil
	})
	raw, err := c.googleSubnets(context.Background(), commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
	failure, ok := err.(*ReadError)
	if !ok || failure.kind != ReadFailureSchema || len(raw) != 0 || err.Error() != googleSubnetsFailure().Error() {
		t.Fatal("existing ReadClient error contract changed", err)
	}
}
