// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGoogleAddressPermissionsConnected(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, fault := range []string{"none", "denied", "unknown", "second matrix drift", "tuple", "tuple alias", "context alias", "state alias", "missing boundary", "duplicate", "quota", "unavailable", "expired", "clock reversed", "canceled", "deadline", "identity", "final identity", "invalid", "parent denied", "parent unknown", "not enforced", "row ordering", "wrong region", "second parent failure", "generic create", "foreign subnet"} {
		t.Run(fault, func(t *testing.T) {
			now := fixedClock()
			target, expected := addressPermissionsFixture(t)
			common := commandContext{account: target.Account, project: target.Project, projectNumber: "123456789", region: target.Region}
			user := strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account)
			if fault == "identity" {
				user = `{"email":"foreign@example.com","verified_email":true}`
			}
			r, counts := identityReaderFixture(t, user, identityProjectFixture, 200)
			c, _ := googleSnapshotClientFixture(t, r)
			c.clock = func() time.Time { return now }
			c.evidenceTTL = time.Minute
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			quotaRefused := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					if fault == "final identity" && calls == 4 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"))), Request: req}, nil
					}
					return base.RoundTrip(req)
				}
				if fault == "quota" && !quotaRefused {
					// Another client in the project used the shared per-minute quota.
					quotaRefused = true
					return &http.Response{StatusCode: 429, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"code":429,"message":"quota"}}`)), Request: req}, nil
				}
				calls++
				if calls > 4 {
					t.Fatal("unexpected retry")
				}
				p := addressPermissionProbe(target, calls%2 == 0)
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != "compute" || input.Tuple.Context.Resource.Type != p.ResourceType || req.Header.Get("X-Goog-User-Project") != target.Project || req.Header.Get("Authorization") != "Bearer fictional-access" {
					t.Fatal("changed insertion context or credentials")
				}
				overall, allow, deny, pab := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"
				if fault == "denied" {
					overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				}
				if fault == "unknown" {
					overall, pab = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
				}
				if fault == "not enforced" {
					pab = "PAB_ACCESS_STATE_NOT_ENFORCED"
				}
				if fault == "second matrix drift" && calls == 4 {
					pab = "PAB_ACCESS_STATE_NOT_ENFORCED"
				}
				if fault == "parent denied" && calls%2 == 0 {
					overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				}
				if fault == "parent unknown" && calls%2 == 0 {
					overall, pab = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
				}
				if fault == "row ordering" {
					p = addressPermissionProbe(target, calls%2 != 0)
				}
				raw := googleContextProvider(t, sdkIAMContextTarget{Probe: p}, overall, allow, deny, pab)
				status := 200
				if fault == "second parent failure" && calls == 4 {
					status = 503
				}
				switch fault {
				case "generic create":
					raw = strings.ReplaceAll(raw, "compute.addresses.createInternal", "compute.addresses.create")
				case "foreign subnet":
					raw = strings.ReplaceAll(raw, "/subnetworks/3001", "/subnetworks/3999")
				case "tuple":
					raw = strings.ReplaceAll(raw, `compute.subnetworks"`, `compute.googleapis.com/Subnetwork"`)
				case "tuple alias":
					raw = strings.Replace(raw, `"accessTuple":`, `"ACCESSTUPLE":`, 1)
				case "context alias":
					raw = strings.Replace(raw, `"conditionContext":`, `"CONDITIONCONTEXT":`, 1)
				case "state alias":
					raw = strings.Replace(raw, `"overallAccessState":`, `"OVERALLACCESSSTATE":`, 1)
				case "missing boundary":
					raw = strings.ReplaceAll(raw, `"principalAccessBoundaryAccessState":"PAB_ACCESS_STATE_ALLOWED"`, ``)
				case "duplicate":
					raw = strings.Replace(raw, `"overallAccessState":`, `"overallAccessState":"CAN_ACCESS","overallAccessState":`, 1)
				case "unavailable":
					status = 503
				case "expired":
					now = now.Add(time.Hour)
				case "clock reversed":
					now = now.Add(-time.Second)
				case "canceled":
					cancel()
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c.googleIdentity = r
			if fault == "deadline" {
				c.commandTimeout = 10 * time.Millisecond
			}
			input := target
			if fault == "invalid" {
				input.SubnetID = "named-parent"
			}
			if fault == "wrong region" {
				common.region = "us-east1"
			}
			got, err := c.readAddressPermissions(ctx, common, input, fixedClock().Add(time.Minute))
			if fault == "none" || fault == "quota" || fault == "denied" || fault == "unknown" || fault == "parent denied" || fault == "parent unknown" || fault == "not enforced" {
				if err != nil || calls != 4 || counts[1] != 3 || counts[2] != 3 {
					t.Fatal("lost matrix or credential bracket", err, calls, *counts)
				}
				var want addressPermissionsWire
				if json.Unmarshal([]byte(expected), &want) != nil {
					t.Fatal("fixture")
				}
				if fault != "none" && fault != "quota" && fault != "not enforced" {
					rows := []*diskLabelIAMWire{&want.Create, &want.Parent}
					if strings.HasPrefix(fault, "parent ") {
						rows = []*diskLabelIAMWire{&want.Parent}
					}
					for _, row := range rows {
						if strings.HasSuffix(fault, "denied") {
							row.Decision.Overall = "CANNOT_ACCESS"
							row.Decision.Allow = "ALLOW_ACCESS_STATE_NOT_GRANTED"
						} else {
							row.Decision.Overall = "UNKNOWN_INFO"
							row.Decision.Boundary = "PAB_ACCESS_STATE_UNKNOWN_INFO"
						}
					}
				}
				if fault == "not enforced" {
					want.Create.Decision.Boundary = "PAB_ACCESS_STATE_NOT_ENFORCED"
					want.Parent.Decision.Boundary = "PAB_ACCESS_STATE_NOT_ENFORCED"
				}
				if got != want {
					t.Fatal("canonical matrix changed")
				}
			} else if err == nil || got != (addressPermissionsWire{}) {
				t.Fatal("partial or unsafe matrix accepted")
			}

			if (fault == "identity" || fault == "invalid" || fault == "wrong region") && calls != 0 {
				t.Fatal("invalid target reached IAM")
			}
			if fault == "quota" && !quotaRefused {
				t.Fatal("quota refusal not exercised")
			}
			if (fault == "unavailable") && calls != 1 {
				t.Fatal("retried failed observation")
			}
		})
	}
}

func TestGoogleAddressPermissionsHoldCredentialSnapshot(t *testing.T) {
	fastGoogleContextQuota(t)
	target, _ := addressPermissionsFixture(t)
	user := strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account)
	r, counts := identityReaderFixture(t, user, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "policytroubleshooter.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if calls > 2 {
			t.Fatal("unexpected request")
		}
		if calls == 1 {
			if err := os.WriteFile(r.filename, []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		probe := addressPermissionProbe(target, calls == 2)
		raw := googleContextProvider(t, sdkIAMContextTarget{Probe: probe}, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	raw, err := r.addressPermissions(context.Background(), target, "123456789")
	if err != nil || calls != 2 || counts[1] != 1 || counts[2] != 1 {
		t.Fatal("matrix credentials reloaded", err, calls, *counts)
	}
	if _, err := parseAddressPermissions(raw, target); err != nil {
		t.Fatal(err)
	}
	if _, err := r.addressPermissions(context.Background(), target, "123456789"); err == nil || calls != 2 {
		t.Fatal("later matrix failed to revalidate credentials")
	}
}

func addressPermissionsFixture(t *testing.T) (addressPermissionsTarget, string) {
	t.Helper()
	base, raw := subnetPermissionsFixture(t)
	target := addressPermissionsTarget{base.Account, base.Project, base.Region, "ctrldb-example-address", "3001"}
	var wire addressPermissionsWire
	if json.Unmarshal([]byte(raw), &wire) != nil {
		t.Fatal("fixture")
	}
	wire.Create.Context.Resource.Name = "projects/example-project/regions/us-central1/addresses/ctrldb-example-address"
	wire.Create.Context.Resource.Type = "compute.addresses"
	wire.Create.Decision.Tuple.Permission = "compute.addresses.createInternal"
	wire.Parent.Context.Resource.Name = "projects/example-project/regions/us-central1/subnetworks/3001"
	wire.Parent.Context.Resource.Type = "compute.subnetworks"
	wire.Parent.Decision.Tuple.Resource = "//compute.googleapis.com/projects/example-project/regions/us-central1/subnetworks/3001"
	wire.Parent.Decision.Tuple.Permission = "compute.subnetworks.use"
	encoded, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return target, string(encoded)
}
