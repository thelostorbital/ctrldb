// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGooglePublicBootSourceFinalImageBracket(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "deprecation", "foreign publisher", "malformed", "denied", "quota", "canceled", "expiry", "identity", "policy denied"} {
		t.Run(fault, func(t *testing.T) {
			var legacy []byte
			if fault == "none" {
				old, _, request, _ := publicBootSourceClient(t)
				p, err := old.ObservePublicBootSource(context.Background(), request)
				if err != nil {
					t.Fatal(err)
				}
				legacy = p.JSON()
			}
			c, sdk, request, fixture := publicBootSourceClient(t)
			if fault == "policy denied" {
				scriptResponse(t, sdk, trustedImagesCommand, strings.Replace(trustedImagesAllow, "ALLOW", "DENY", 1), 0)
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", request.Account), identityProjectFixture, 200)
			base, calls, policies := r.base, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			policyObserved := func() bool {
				return policies > 0
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, ":getEffectiveOrgPolicy") {
					policies++
					if calls != 3 {
						t.Fatal("policy outside image brackets")
					}
					raw := trustedImagesAllow
					if fault == "policy denied" {
						raw = strings.Replace(raw, "ALLOW", "DENY", 1)
					}
					return inheritedRoleHTTPResponse(req, raw, 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					if fault == "identity" && req.URL.Host == "www.googleapis.com" && policies == 2 {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityUserFixture, "operator@", "foreign@"), 200), nil
					}
					return base.RoundTrip(req)
				}
				calls++
				selector := "family/ubuntu-2204-lts"
				if calls == 2 || calls == 4 {
					selector = "12345"
				}
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/ubuntu-os-cloud/global/images/"+selector || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unbound final image")
				}
				if (calls == 4) != policyObserved() {
					t.Fatal("image/policy bracket order")
				}
				raw, status := fixture, 200
				if calls == 4 {
					switch fault {
					case "replacement":
						raw = strings.Replace(raw, `"id":"12345"`, `"id":"12346"`, 1)
					case "deprecation":
						raw = `{"deprecated":{"state":"DEPRECATED"},` + raw[1:]
					case "foreign publisher":
						raw = strings.Replace(raw, "ubuntu-os-cloud", "foreign-images", 1)
					case "malformed":
						raw = `{`
					case "denied":
						status = 403
					case "quota":
						status = 429
					case "canceled":
						cancel()
					case "expiry":
						at = at.Add(c.evidenceTTL)
					}
					if status != 200 {
						raw = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`
					}
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			p, err := c.ObservePublicBootSource(ctx, request)
			if fault == "none" {
				if err != nil || !bytes.Equal(p.JSON(), legacy) {
					t.Fatal("public source canonical record changed", err)
				}
			} else if err == nil || len(p.JSON()) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("unsafe source", err)
			}
			want := 4
			if fault == "identity" || fault == "policy denied" {
				want = 3
			}
			if calls != want {
				t.Fatal("missing or retried bracket", calls)
			}
			wantPolicies := 2
			if fault == "policy denied" {
				wantPolicies = 1
			}
			if policies != wantPolicies {
				t.Fatal("policy observations reused", policies)
			}
			log := strings.Join(commandLog(t, sdk), "\n")
			if strings.Contains(log, "compute images") || strings.Contains(log, "resource-manager org-policies") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGooglePublicBootSourceLegacyFinalReadFreshWithReuse(t *testing.T) {
	c, sdk, r, fixture := publicBootSourceClient(t)
	c.reuseIdentities()
	scriptResponseSequence(t, sdk, "compute_images_describe_12345", fixture, strings.Replace(fixture, `"id":"12345"`, `"id":"12346"`, 1))
	p, err := c.ObservePublicBootSource(context.Background(), r)
	if err == nil || len(p.JSON()) != 0 || strings.Count(strings.Join(commandLog(t, sdk), "\n"), "compute images describe 12345") != 2 {
		t.Fatal("final replacement concealed by reuse", err)
	}
}
