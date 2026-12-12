// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleSubnetObservationAdmission(t *testing.T) {
	for _, fault := range []string{"none", "denied", "malformed", "wrong name", "private access", "public CIDR", "secondary", "wrong network", "wrong region", "special purpose", "ipv6", "flow logs", "multiple", "identity drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentSubnet), networkTarget(t)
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
				if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/regions/us-central1/subnetworks") || req.URL.Query().Get("filter") != `name eq ".*\bctrldb\-test\-subnet\b.*"` {
					t.Fatal("unsafe observation")
				}
				rows, status := presentSubnet, 200
				switch fault {
				case "denied":
					rows = `[]`
					status = 403
				case "malformed":
					rows = `null`
				case "wrong name":
					rows = strings.ReplaceAll(rows, "ctrldb-test-subnet", "ctrldb-other-subnet")
				case "private access":
					rows = strings.ReplaceAll(rows, `"privateIpGoogleAccess":true`, `"privateIpGoogleAccess":false`)
				case "public CIDR":
					rows = strings.ReplaceAll(rows, "10.40.0.0/24", "8.8.8.0/24")
				case "secondary":
					rows = strings.ReplaceAll(rows, `"stackType":"IPV4_ONLY"`, `"stackType":"IPV4_ONLY","secondaryIpRanges":[{"ipCidrRange":"10.41.0.0/24"}]`)
				case "wrong network":
					rows = strings.ReplaceAll(rows, "global/networks/ctrldb-test-vpc", "global/networks/other-network")
				case "wrong region":
					rows = strings.ReplaceAll(rows, "us-central1", "us-east1")
				case "special purpose":
					rows = strings.ReplaceAll(rows, `"purpose":"PRIVATE"`, `"purpose":"REGIONAL_MANAGED_PROXY"`)
				case "ipv6":
					rows = strings.ReplaceAll(rows, "IPV4_ONLY", "IPV4_IPV6")
				case "flow logs":
					rows = strings.ReplaceAll(rows, `"enableFlowLogs":false`, `"enableFlowLogs":true`)
				case "multiple":
					rows = strings.TrimSuffix(rows, "]") + "," + strings.TrimPrefix(rows, "[")
				case "cancel":
					cancel()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, status), nil
			})
			approvals := 0
			got, err := c.applyResource(ctx, resources[0], true, func() error { approvals++; return nil })
			if approvals != 0 || len(fake.calls) != 0 || calls != 1 {
				t.Fatal("observation failure mutated, retried or fell back", approvals, len(fake.calls), calls)
			}
			if fault == "none" {
				if err != nil || got.IncarnationID != subnetIncarnation || got.Outcome != NetworkResourceAlreadyPresent {
					t.Fatal("existing network changed", err)
				}
				return
			}
			kind := NetworkFailureDrift
			switch fault {
			case "denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			case "malformed", "wrong name", "wrong region", "multiple":
				kind = NetworkFailureSchema
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}

func TestGoogleSubnetObservationPostCreateCustody(t *testing.T) {
	for _, fault := range []string{"none", "denied", "absent", "replaced", "final identity"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentSubnet), networkTarget(t)
			c, fake := testNetworkClient(t, ok(subnetCreationFixture()))
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, reads, routes := r.base, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && reads == 2 && fault == "final identity" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if res, ok := simulateNativeNetworkWrite(t, req, fake); ok {
					return res, nil
				}
				switch {
				case strings.HasSuffix(req.URL.Path, "/aggregated/subnetworks"):
					return inheritedRoleHTTPResponse(req, `{"items":{}}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/subnetworks"):
					reads++
					if reads == 1 {
						return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
					}
					if reads != 2 {
						t.Fatal("observation retried")
					}
					if fault == "denied" {
						return inheritedRoleHTTPResponse(req, `{}`, 403), nil
					}
					rows := presentSubnet
					if fault == "absent" {
						rows = "[]"
					}
					if fault == "replaced" {
						rows = strings.ReplaceAll(rows, `"id":"`+subnetIncarnation+`"`, `"id":"9999"`)
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/routes"):
					routes++
					rows := networkRoutesFixture()
					if routes == 2 {
						rows = subnetRoutesFixture()
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/operations"):
					rows := "[]"
					if strings.HasPrefix(req.URL.Query().Get("filter"), "(targetId eq ") {
						rows = subnetInsertionFixture()
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				default:
					t.Fatal("unexpected capability")
					return nil, nil
				}
			})
			result, err := c.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			if fault == "none" {
				if err != nil {
					t.Fatal("valid subnet creation failed", err)
				}
			} else {
				assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationOccurred)
			}
			if reads != 2 || countCreates(fake.calls) != 1 || len(fake.calls) != 1 || len(result.Created) != 1 || result.Created[0].IncarnationID != subnetIncarnation || result.Created[0].CreationEvidence == nil || len(result.Created[0].CreationEvidence.Routes) != 1 {
				t.Fatal("creation custody lost or mutation repeated")
			}
		})
	}
}
