// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleFirewallObservationAdmission(t *testing.T) {
	for _, fault := range []string{"none", "internal", "denied", "malformed", "name", "network", "direction", "disabled", "priority", "missing priority", "description", "public source", "source account", "target account", "destination", "deny rule", "logging", "protocol", "port range", "extra port", "target tag", "duplicate", "identity drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentFirewall), networkTarget(t)
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
			id := "test-iap-firewall"
			if fault == "internal" {
				id = "test-internal-firewall"
			}
			expected := resources[0]
			for _, r := range resources {
				if r.resource.ID == id {
					expected = r
				}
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
				if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/global/firewalls") || req.URL.Query().Get("filter") != googleNamedFirewallsFilter(expected.resource.Name) || req.URL.Query().Get("fields") != googleNamedFirewallsProjection {
					t.Fatal("unsafe firewall request")
				}
				rows, status := presentFirewall(id), 200
				switch fault {
				case "denied":
					status = 403
				case "malformed":
					rows = `null`
				case "name":
					rows = strings.ReplaceAll(rows, expected.resource.Name, "other-firewall")
				case "network":
					rows = strings.ReplaceAll(rows, "networks/ctrldb-test-vpc", "networks/other-vpc")
				case "direction":
					rows = strings.ReplaceAll(rows, "INGRESS", "EGRESS")
				case "disabled":
					rows = strings.ReplaceAll(rows, `"disabled":false`, `"disabled":true`)
				case "priority":
					rows = strings.ReplaceAll(rows, `"priority":1000`, `"priority":1001`)
				case "missing priority":
					rows = strings.ReplaceAll(rows, `"priority":1000,`, ``)
				case "description":
					rows = strings.ReplaceAll(rows, "ctrldb-ownership", "other-ownership")
				case "public source":
					rows = strings.ReplaceAll(rows, "35.235.240.0/20", "0.0.0.0/0")
				case "source account":
					rows = strings.Replace(rows, `"network"`, `"sourceServiceAccounts":["foreign@example.com"],"network"`, 1)
				case "target account":
					rows = strings.Replace(rows, `"network"`, `"targetServiceAccounts":["foreign@example.com"],"network"`, 1)
				case "destination":
					rows = strings.Replace(rows, `"network"`, `"destinationRanges":["0.0.0.0/0"],"network"`, 1)
				case "deny rule":
					rows = strings.Replace(rows, `"network"`, `"denied":[{"IPProtocol":"tcp","ports":["22"]}],"network"`, 1)
				case "logging":
					rows = strings.ReplaceAll(rows, `"enable":false`, `"enable":true`)
				case "protocol":
					rows = strings.ReplaceAll(rows, `"tcp"`, `"udp"`)
				case "port range":
					rows = strings.ReplaceAll(rows, `["22"]`, `["22-23"]`)
				case "extra port":
					rows = strings.ReplaceAll(rows, `["22"]`, `["22","23"]`)
				case "target tag":
					rows = strings.ReplaceAll(rows, "ctrldb-test-node", "production-node")
				case "duplicate":
					rows = strings.TrimSuffix(rows, "]") + "," + strings.TrimPrefix(rows, "[")
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, status), nil
			})
			approvals := 0
			got, err := c.applyResource(ctx, expected, true, func() error { approvals++; return nil })
			if approvals != 0 || len(fake.calls) != 0 || calls != 1 {
				t.Fatal("observation mutated or retried")
			}
			if fault == "none" || fault == "internal" {
				want := iapIncarnation
				if fault == "internal" {
					want = internalIncarnation
				}
				if err != nil || got.IncarnationID != want || got.Outcome != NetworkResourceAlreadyPresent {
					t.Fatal("valid firewall rejected", err)
				}
				return
			}
			kind := NetworkFailureDrift
			switch fault {
			case "denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			case "malformed", "name", "duplicate":
				kind = NetworkFailureSchema
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}
func TestGoogleFirewallObservationPostCreateCustody(t *testing.T) {
	for _, fault := range []string{"none", "denied", "absent", "replaced", "final identity"} {
		t.Run(fault, func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentFirewall), networkTarget(t)
			c, fake := testNetworkClient(t, ok(firewallCreationFixture("test-iap-firewall")))
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, reads := r.base, 0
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
				case strings.HasSuffix(req.URL.Path, "/firewalls"):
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
					rows := presentFirewall("test-iap-firewall")
					if fault == "absent" {
						rows = "[]"
					}
					if fault == "replaced" {
						rows = strings.ReplaceAll(rows, `"id":"`+iapIncarnation+`"`, `"id":"9999"`)
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				case strings.HasSuffix(req.URL.Path, "/operations"):
					rows := "[]"
					if strings.HasPrefix(req.URL.Query().Get("filter"), "(targetId eq ") {
						rows = firewallInsertionFixture("test-iap-firewall")
					}
					return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
				default:
					t.Fatal("unexpected capability")
					return nil, nil
				}
			})
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
			approvals := 0
			result, err := c.applyResource(context.Background(), resources[0], true, func() error { approvals++; return nil })
			if fault == "none" {
				if err != nil {
					t.Fatal("valid firewall creation failed", err)
				}
			} else {
				assertNetworkFailure(t, fault, err, NetworkFailureUnverified, domain.MutationOccurred)
			}
			if reads != 2 || countCreates(fake.calls) != 1 || len(fake.calls) != 1 || approvals != 2 || result.IncarnationID != iapIncarnation || result.CreationEvidence == nil || result.Outcome != NetworkResourceCreated {
				t.Fatal("creation custody lost or mutation repeated")
			}
		})
	}
}
func TestGoogleFirewallObservationApprovalStopsMutation(t *testing.T) {
	for _, rejectAt := range []int{1, 2} {
		t.Run(string(rune('0'+rejectAt)), func(t *testing.T) {
			intent, target := networkIntent(bootstrap.IntentFirewall), networkTarget(t)
			resources, err := expectedNetworkResources(intent, networkStepResources(intent.Kind), target)
			if err != nil {
				t.Fatal(err)
			}
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base := r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" || (!strings.HasSuffix(req.URL.Path, "/firewalls") && !strings.HasSuffix(req.URL.Path, "/operations")) {
					t.Fatal("unexpected capability")
				}
				return inheritedRoleHTTPResponse(req, `{"items":[]}`, 200), nil
			})
			sentinel := errors.New("approval rejected")
			approvals := 0
			_, err = c.applyResource(context.Background(), resources[0], true, func() error {
				approvals++
				if approvals == rejectAt {
					return sentinel
				}
				return nil
			})
			if !errors.Is(err, sentinel) || approvals != rejectAt || len(fake.calls) != 0 {
				t.Fatal("failed approval dispatched mutation", err, approvals, len(fake.calls))
			}
		})
	}
}
