// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleNetworkCreateIAMConnected(t *testing.T) {
	fastGoogleContextQuota(t)
	faults := []string{"none", "denied", "unknown", "second drift", "tuple", "missing boundary", "duplicate", "quota", "unavailable", "expired", "clock reversed", "canceled", "deadline", "identity", "final identity", "invalid"}
	for _, key := range strings.Fields("accessTuple principal fullResourceName permission conditionContext resource name service type overallAccessState allowPolicyExplanation allowAccessState denyPolicyExplanation denyAccessState pabPolicyExplanation principalAccessBoundaryAccessState") {
		faults = append(faults, "alias "+key)
	}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			now := fixedClock()
			target := networkCreateIAMTarget{"operator@example.com", "example-project", "test-network"}
			common := commandContext{account: target.Account, project: target.Project, projectNumber: "123456789"}
			user := identityUserFixture
			if fault == "identity" {
				user = `{"email":"foreign@example.com","verified_email":true}`
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			c, _ := googleSnapshotClientFixture(t, r)
			c.clock = func() time.Time { return now }
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			quotaRefused := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					if fault == "final identity" && calls == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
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
				if calls > 2 {
					t.Fatal("unexpected retry")
				}
				p := networkCreateIAMProbe(target)
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != "compute" || input.Tuple.Context.Resource.Type != "compute.networks" || req.Header.Get("X-Goog-User-Project") != target.Project || req.Header.Get("Authorization") != "Bearer fictional-access" {
					t.Fatal("changed insertion context or credentials")
				}
				overall, allow, deny, pab := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"
				if fault == "denied" {
					overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				}
				if fault == "unknown" {
					overall, pab = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
				}
				if fault == "second drift" && calls == 2 {
					pab = "PAB_ACCESS_STATE_NOT_ENFORCED"
				}
				raw := googleContextProvider(t, sdkIAMContextTarget{Probe: p}, overall, allow, deny, pab)
				if strings.HasPrefix(fault, "alias ") {
					key := strings.TrimPrefix(fault, "alias ")
					original := `"` + key + `":`
					if strings.Count(raw, original) != 1 {
						t.Fatal("fixture does not contain exactly one target field")
					}
					alias := `"` + strings.ToUpper(key[:1]) + key[1:] + `":`
					raw = strings.Replace(raw, original, alias, 1)
				}
				status := 200
				switch fault {
				case "tuple":
					raw = strings.ReplaceAll(raw, `compute.networks"`, `compute.googleapis.com/Network"`)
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
				input.Name = "../foreign"
			}
			got, err := c.readNetworkCreateIAM(ctx, common, input, fixedClock().Add(time.Minute))
			if fault == "none" || fault == "quota" || fault == "denied" || fault == "unknown" {
				if err != nil || calls != 2 {
					t.Fatal("lost observation", err, calls)
				}
				wantOverall, wantAllow, wantPAB := "CAN_ACCESS", "GRANTED", "ALLOWED"
				if fault == "denied" {
					wantOverall, wantAllow = "CANNOT_ACCESS", "NOT_GRANTED"
				}
				if fault == "unknown" {
					wantOverall, wantPAB = "UNKNOWN_INFO", "UNKNOWN_INFO"
				}
				want, parseErr := parseNetworkCreateIAM([]byte(networkCreateIAMFixture(t, target, wantOverall, wantAllow, "NOT_DENIED", wantPAB)), target)
				if parseErr != nil || got != want {
					t.Fatal("canonical evidence changed", parseErr)
				}
			} else if err == nil || got != (diskLabelIAMWire{}) {
				t.Fatal("unsafe evidence accepted")
			}
			if (fault == "identity" || fault == "invalid") && calls != 0 {
				t.Fatal("invalid target reached IAM")
			}
			if fault == "quota" && !quotaRefused {
				t.Fatal("quota refusal not exercised")
			}
			if (fault == "unavailable" || strings.HasPrefix(fault, "alias ")) && calls != 1 {
				t.Fatal("retried failed observation")
			}
		})
	}
}

func TestGooglePlannedNetworkPermissions(t *testing.T) {
	for _, fault := range []string{"none", "denied", "boundary unknown", "boundary missing", "context drift", "project identity drift", "appeared", "expired", "canceled", "provider failure"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, request, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			source, err := c.ObservePublicBootSource(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, source)
			requests, err := plan.NetworkRequests(fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			var body struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(requests[0].Body, &body) != nil {
				t.Fatal("fixture")
			}
			target := networkCreateIAMTarget{"operator@example.invalid", requests[0].Project, body.Name}
			raw := networkCreateIAMFixture(t, target, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
			if fault == "denied" {
				raw = networkCreateIAMFixture(t, target, "CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED")
			}
			if fault == "boundary unknown" {
				raw = networkCreateIAMFixture(t, target, "UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO")
			}
			if fault == "boundary missing" {
				raw = strings.ReplaceAll(raw, `,"boundary":"PAB_ACCESS_STATE_ALLOWED"`, "")
			}
			scriptResponse(t, sdk, "compute_networks_list", "[]", 0)
			if fault == "appeared" {
				collision := `[{"name":"` + target.Name + `","selfLink":"https://www.googleapis.com/compute/v1/projects/` + target.Project + `/global/networks/` + target.Name + `"}]`
				scriptResponseSequence(t, sdk, "compute_networks_list", "[]", "[]", collision)
			}
			if fault == "project identity drift" {
				scriptResponseSequence(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`)
			}
			var expected []byte
			if fault == "none" {
				python := filepath.Join(t.TempDir(), "python")
				if err := os.WriteFile(python, []byte("#!/bin/sh\nprintf '%s' '"+raw+"'\n"), 0700); err != nil {
					t.Fatal(err)
				}
				info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
				scriptResponse(t, sdk, "info", string(info), 0)
				legacy, err := c.ObservePlannedNetworkPermissions(context.Background(), plan)
				if err != nil {
					t.Fatal("legacy baseline", err)
				}
				expected = legacy.JSON()
			}
			user, _ := json.Marshal(map[string]any{"email": target.Account, "verified_email": true})
			r, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := r.base
			calls, networks, projects := 0, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				response := func(body string, status int) (*http.Response, error) {
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
				}
				if req.URL.Host == "policytroubleshooter.googleapis.com" {
					calls++
					if calls > 2 {
						t.Fatal("unexpected IAM replay")
					}
					if fault == "provider failure" {
						return response(`{"error":{"message":"SYNTHETIC_SECRET"}}`, 503)
					}
					var wire diskLabelIAMWire
					if json.Unmarshal([]byte(raw), &wire) != nil {
						t.Fatal("fixture")
					}
					probe := networkCreateIAMProbe(target)
					if fault == "context drift" && calls == 2 {
						probe.ResourceName = "projects/example-project/global/networks/foreign-network"
					}
					return response(googleContextProvider(t, sdkIAMContextTarget{Probe: probe}, wire.Decision.Overall, wire.Decision.Allow, wire.Decision.Deny, wire.Decision.Boundary), 200)
				}
				if req.URL.Host == "compute.googleapis.com" {
					networks++
					if fault == "appeared" && networks >= 3 {
						return response(`{"items":[{"name":"`+target.Name+`","selfLink":"https://www.googleapis.com/compute/v1/projects/`+target.Project+`/global/networks/`+target.Name+`"}]}`, 200)
					}
					return response(`{}`, 200)
				}
				if req.URL.Host == "cloudresourcemanager.googleapis.com" {
					projects++
					if fault == "project identity drift" && projects > 1 {
						return response(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200)
					}
				}
				return base.RoundTrip(req)
			})
			c.googleIdentity = r

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "expired" {
				c.clock = func() time.Time { return fixedClock().Add(time.Hour) }
			}
			before := len(commandLog(t, sdk))
			proof, err := c.ObservePlannedNetworkPermissions(ctx, plan)
			if fault == "none" {
				if err != nil || !proof.FreshFor(plan, fixedClock()) || proof.ProjectNumber() != "123456789" || !bytes.Equal(expected, proof.JSON()) {
					t.Fatal(err)
				}
				if proof.FreshFor(provision.Plan{}, fixedClock()) || proof.FreshFor(plan, fixedClock().Add(30*time.Second)) || proof.FreshFor(plan, fixedClock().Add(-time.Second)) {
					t.Fatal("scope escaped")
				}
				original := string(proof.JSON())
				proof.JSON()[0] = '!'
				if string(proof.JSON()) != original {
					t.Fatal("mutable receipt")
				}
				broken := proof
				broken.decision = diskLabelIAMWire{}
				if broken.FreshFor(plan, fixedClock()) {
					t.Fatal("lost boundary evidence accepted")
				}
			} else if err == nil || len(proof.JSON()) != 0 {
				t.Fatal("unsafe permission proof", fault)
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider output leaked")
			}
			commands := commandLog(t, sdk)[before:]
			if (fault == "canceled" || fault == "expired") && len(commands) != 0 {
				t.Fatal("invalid input dispatched")
			}
			for _, call := range commands {
				if strings.Contains(call, " create ") || strings.Contains(call, " delete ") || strings.Contains(call, " update ") {
					t.Fatal("read mutated provider")
				}
			}
		})
	}
}

// Explicit read-only provider compatibility probe; never creates a network.
func TestGoogleNetworkCreateIAMInstalled(t *testing.T) {
	path := os.Getenv("CTRLDB_TEST_NETWORK_CREATE_IAM_TARGET")
	if path == "" {
		t.Skip("explicit insertion-context observation not configured")
	}
	raw, err := os.ReadFile(path)
	var input struct {
		Target        networkCreateIAMTarget `json:"target"`
		ProjectNumber string                 `json:"projectNumber"`
	}
	if err != nil || len(raw) > 64<<10 || decodeProviderJSON(raw, &input, false) != nil || !input.Target.valid() || input.ProjectNumber == "" {
		t.Fatal("invalid target")
	}
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Fatal("explicit ADC required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	reader := newGoogleIdentityReader(filename)
	first, err := reader.networkCreateIAM(ctx, input.Target, input.ProjectNumber)
	if err != nil {
		t.Fatal("live first observation", err)
	}
	second, err := reader.networkCreateIAM(ctx, input.Target, input.ProjectNumber)
	if err != nil || string(first) != string(second) {
		t.Fatal("live observation drift", err)
	}
	if _, err := parseNetworkCreateIAM(second, input.Target); err != nil {
		t.Fatal("live context invalid", err)
	}
	t.Log("two canonical exact insertion-context observations agree; no network creation or IAM changes")
}
