// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleIAMProofPreservesBootstrapEvidence(t *testing.T) {
	fastGoogleContextQuota(t)
	request := testBootstrapProofRequest(t)
	probes := bootstrapProofProbes(t, request)
	sim := newIAMSimulator(t)
	seedOracle(sim, probes)
	legacy, err := testIAMClient(t, sim).ProveBootstrapPermissions(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := json.Marshal(legacy)
	for _, fault := range []string{"none", "denied", "unknown", "tuple", "unavailable", "identity", "expired", "clock reversed", "canceled", "deadline", "unapproved"} {
		t.Run(fault, func(t *testing.T) {
			sim := newIAMSimulator(t)
			seedOracle(sim, probes)
			c := testIAMClient(t, sim)
			now := fixedClock()
			c.clock = func() time.Time { return now }
			user, _ := json.Marshal(map[string]any{"email": request.Account, "verified_email": true})
			if fault == "identity" {
				user = []byte(`{"email":"foreign@example.invalid","verified_email":true}`)
			}
			r, counts := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := r.base
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if calls > len(probes) {
					t.Fatal("unexpected replay")
				}
				p := probes[calls-1]
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if req.Method != "POST" || json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Type != p.ResourceType || input.Tuple.Context.Resource.Service != p.ResourceService {
					t.Fatal("proof tuple changed")
				}
				overall, deny := "CAN_ACCESS", "DENY_ACCESS_STATE_NOT_DENIED"
				if fault == "denied" {
					overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
				}
				if fault == "unknown" {
					overall, deny = "UNKNOWN_INFO", "DENY_ACCESS_STATE_UNKNOWN_INFO"
				}
				raw := googleContextProvider(t, sdkIAMContextTarget{Account: request.Account, Project: request.Configuration.Project(), Probe: p}, overall, "ALLOW_ACCESS_STATE_GRANTED", deny, "PAB_ACCESS_STATE_ALLOWED")
				status := 200
				switch fault {
				case "tuple":
					raw = strings.ReplaceAll(raw, p.ResourceName, "projects/foreign-project")
				case "unavailable":
					status, raw = 403, `{"error":{"message":"sensitive"}}`
				case "expired":
					now = request.Preflight.ValidUntil()
				case "clock reversed":
					now = fixedClock().Add(-time.Second)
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
			input := request
			if fault == "unapproved" {
				input.Account = ""
			}
			got, err := c.ProveBootstrapPermissions(ctx, input)
			raw, _ := json.Marshal(got)
			if fault == "none" {
				if err != nil || !bytes.Equal(raw, expected) || calls != len(probes) || counts[2] != calls {
					t.Fatal("bootstrap evidence changed", err, calls, len(probes), counts[2])
				}
			} else if err == nil || len(got.Grants) != 0 {
				t.Fatal("unsafe permission evidence accepted", fault)
			}
			if len(sim.calls) != 0 || sim.mutations != 0 {
				t.Fatal("legacy fallback or mutation")
			}
			if fault == "unapproved" && (calls != 0 || counts[0] != 0) {
				t.Fatal("unapproved proof reached provider")
			}
			if fault == "identity" && calls != 0 {
				t.Fatal("foreign identity reached IAM")
			}
		})
	}
}

func TestGoogleIAMProofPreservesPositiveAndNegativeMatrix(t *testing.T) {
	fastGoogleContextQuota(t)
	request := testProofRequest(t)
	probes, err := IAMExpectedProbes(request.Principals, request.Configuration, request.Preflight, testGateIntent().StepID)
	if err != nil {
		t.Fatal(err)
	}
	sim := newIAMSimulator(t)
	seedOracle(sim, probes)
	c := testIAMClient(t, sim)
	legacy, err := c.ProvePermissions(context.Background(), testGateAuthorization(request), testGateIntent(), request)
	if err != nil {
		t.Fatal(err)
	}
	user, _ := json.Marshal(map[string]any{"email": request.Account, "verified_email": true})
	r, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
	base := r.base
	calls, negatives := 0, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "policytroubleshooter.googleapis.com" {
			return base.RoundTrip(req)
		}
		if calls >= len(probes) {
			t.Fatal("unexpected replay")
		}
		p := probes[calls]
		calls++
		overall, allow := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED"
		if p.Expected == IAMDecisionNotGranted {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
			negatives++
		}
		raw := googleContextProvider(t, sdkIAMContextTarget{Account: request.Account, Project: request.Project, Probe: p}, overall, allow, "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_NOT_ENFORCED")
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	c.googleIdentity = r
	before := len(sim.calls)
	got, err := c.ProvePermissions(context.Background(), testGateAuthorization(request), testGateIntent(), request)
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(legacy)
	if err != nil || !bytes.Equal(a, b) || calls != len(probes) || negatives == 0 || len(sim.calls) != before || sim.mutations != 0 {
		t.Fatal("matrix changed or fallback", err, calls, negatives)
	}
}

func TestGoogleIAMProofCredentialSelection(t *testing.T) {
	scratch := t.TempDir()
	if err := os.Chmod(scratch, 0700); err != nil {
		t.Fatal(err)
	}
	options := IAMClientOptions{GcloudPath: readHelperExecutable(t), SearchPath: "/usr/bin:/bin", Home: t.TempDir(), CloudSDKConfig: t.TempDir(), Locale: "C.UTF-8", CommandTimeout: time.Second, ScratchDirectory: scratch, Clock: fixedClock}
	options.GoogleCredentialsFile = "relative.json"
	if _, err := NewIAMClient(options); err == nil {
		t.Fatal("relative credentials accepted")
	}
	options.GoogleCredentialsFile = filepath.Join(t.TempDir(), "missing-adc.json")
	c, err := NewIAMClient(options)
	if err != nil || c.googleIdentity == nil {
		t.Fatal("explicit reader not selected", err)
	}
	target := googleContextTarget()
	if _, err := c.readContextPermission(context.Background(), commandContext{account: target.Account, project: target.Project}, target.Probe); err == nil {
		t.Fatal("missing ADC accepted")
	}
}
