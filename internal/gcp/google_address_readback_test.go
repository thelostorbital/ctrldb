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

func originalAddressFixture(t *testing.T) (addressSubmission, []byte, []byte) {
	t.Helper()
	target := addressTargetFixture(t)
	var body provisionedAddressBody
	if json.Unmarshal(target.Body, &body) != nil {
		t.Fatal("address body")
	}
	at := fixedClock()
	s := addressSubmission{target: target, addressID: "5001", addressName: body.Name, dispatchedAt: at}
	scope := "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"
	a := provisionedAddressReadback{provisionedAddressBody: body, ID: "5001", SelfLink: scope + "/addresses/" + body.Name, Created: at, Region: scope, Status: "RESERVED", Tier: "PREMIUM", IPVersion: "IPV4", LabelFingerprint: "AQAB"}
	a.Subnetwork = "https://www.googleapis.com/compute/v1/" + body.Subnetwork
	raw, _ := json.Marshal(a)
	op, _ := json.Marshal(addressSubmissionWire{EndTime: at.Add(time.Second)})
	return s, raw, op
}

func TestGoogleOriginalAddressCanonicalAndFresh(t *testing.T) {
	var baseline []byte
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "late ID", "late id alias", "late users alias", "late fingerprint alias", "late fingerprint", "late user", "late unknown", "late duplicate", "late malformed", "late denied", "dependencies", "expired", "canceled"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				s, good, op := originalAddressFixture(t)
				second := string(good)
				switch fault {
				case "late ID":
					second = strings.Replace(second, `"id":"5001"`, `"id":"5999"`, 1)
				case "late id alias":
					second = strings.Replace(second, `"id":`, `"ID":`, 1)
				case "late users alias":
					second = strings.TrimSuffix(second, "}") + `,"USERS":[]}`
				case "late fingerprint alias":
					second = strings.Replace(second, `"labelFingerprint":`, `"LABELFINGERPRINT":`, 1)
				case "late fingerprint":
					second = strings.Replace(second, `"labelFingerprint":"AQAB"`, `"labelFingerprint":"ACAB"`, 1)
				case "late user":
					second = strings.TrimSuffix(second, "}") + `,"users":["foreign-instance"]}`
				case "late unknown":
					second = strings.TrimSuffix(second, "}") + `,"unknown":true}`
				case "late duplicate":
					second = strings.TrimSuffix(second, "}") + `,"id":"5001"}`
				case "late malformed":
					second = `{`
				}
				calls := 0
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", s.target.Account), identityProjectFixture, 200)
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/regions/us-central1/addresses/5001" || req.URL.Query().Get("fields") != provisionedAddressFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" || calls > 2 {
						t.Fatal("address request scope or dispatch count changed")
					}
					body, status := string(good), 200
					if calls == 2 {
						body = second
						if fault == "late denied" {
							body, status = `{"error":{"message":"sensitive detail"}}`, 403
						}
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				var c *ReadClient
				var sdk string
				var runtime sdkRuntime
				if native {
					c, runtime, sdk = googleSnapshotClientFixture(t, r)
				} else {
					c, sdk = testReadClient(t, "valid", 5*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
					installIdentitySnapshotSDK(t, c, sdk, "")
					var runtimeErr error
					runtime, runtimeErr = discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
					if runtimeErr != nil {
						t.Fatal(runtimeErr)
					}
				}
				c.reuseIdentities()
				scriptResponseSequence(t, sdk, "compute_addresses_describe_5001", string(good), second)
				// Deny only the second observation on both transports.
				if !native && fault == "late denied" {
					scriptResponse(t, sdk, "compute_addresses_describe_5001.2", "denied", 23)
				}
				p := &approvedPrivateNetwork{until: fixedClock().Add(time.Minute), owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c, runtime: runtime}, storage: approvedDeploymentStorage{gate: &approvedDeploymentStorageGate{guard: deploymentDeletionGuardRequest{ProjectNumber: "123456789"}}}}}
				// Exercise the existing verified-dependency reuse boundary. Removing
				// its entry below forces the real dependency custody rejection.
				dependencies := []byte(`{"originalRouter":"verified"}`)
				p.checks.entries = map[string]dependencyCheck{"address": {raw: dependencies, at: fixedClock(), mutations: mutationVersion(addressKinds)}}
				if fault == "dependencies" {
					p.checks.entries = nil
				}
				if fault == "expired" {
					p.until = fixedClock()
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				proof, err := p.verifyAddressReadback(ctx, s, op)
				if (err == nil) != (fault == "none") || (err != nil && (len(proof) != 0 || strings.Contains(err.Error(), "sensitive"))) {
					t.Fatal("address readback decision changed", err)
				}
				if fault == "none" {
					canonical, matchErr := matchProvisionedAddress(good, s, addressSubmissionWire{EndTime: s.dispatchedAt.Add(time.Second)})
					wanted, _ := json.Marshal(struct {
						Address, Dependencies json.RawMessage
						ProjectNumber         string
					}{canonical, dependencies, "123456789"})
					if matchErr != nil || !bytes.Equal(wanted, proof) {
						t.Fatal("canonical proof changed")
					}
					if !native {
						baseline = proof
					} else if !bytes.Equal(baseline, proof) {
						t.Fatal("transport changed proof bytes")
					}
				}
				want := 2
				if fault == "expired" || fault == "canceled" {
					want = 0
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if native {
					if calls != want || strings.Contains(log, "compute addresses describe") {
						t.Fatal("fresh reads or no-fallback boundary changed", calls, want)
					}
				} else {
					if strings.Count(log, "compute addresses describe 5001") != want {
						t.Fatal("legacy freshness changed", log)
					}
				}
			})
		}
	}
}

func TestGoogleOriginalAddressFailuresAndAdmission(t *testing.T) {
	for _, fault := range []string{"403", "404", "429", "503", "oversized", "identity", "project number", "name selector", "region", "deadline", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			calls, base := 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				code := map[string]int{"403": 403, "404": 404, "429": 429, "503": 503}[fault]
				body := `{"error":{"message":"sensitive detail"}}`
				if fault == "oversized" {
					code, body = 200, strings.Repeat(" ", int(readStdoutLimit)+1)
				}
				return inheritedRoleHTTPResponse(req, body, code), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond, clock: fixedClock}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			id, region := "5001", "us-central1"
			if fault == "project number" {
				common.projectNumber = "987654321"
			}
			if fault == "name selector" {
				id = "example-address"
			}
			if fault == "region" {
				region = "../other"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readOriginalAddress(ctx, common, region, id)
			want := 1
			if fault == "identity" || fault == "project number" || fault == "name selector" || fault == "region" || fault == "canceled" {
				want = 0
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe/retried address observation", err, calls)
			}
		})
	}
}

func TestGoogleOriginalAddressCapability(t *testing.T) {
	target := googleOriginalAddressTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "us-central1", "5001"}
	for _, fault := range []string{"host", "project", "region", "name", "query", "conditional", "method", "body", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "project":
				req.URL.Path = strings.Replace(req.URL.Path, "example-project", "foreign-project", 1)
			case "region":
				req.URL.Path = strings.Replace(req.URL.Path, "us-central1", "us-east1", 1)
			case "name":
				req.URL.Path = strings.Replace(req.URL.Path, "5001", "example-address", 1)
			case "query":
				req.URL.RawQuery = "fields=name"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "method":
				req.Method = "DELETE"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "scheme":
				req.URL.Scheme = "http"
			case "fragment":
				req.URL.Fragment = "extra"
			case "user":
				req.URL, _ = req.URL.Parse("https://other@compute.googleapis.com" + target.path())
			case "host override":
				req.Host = "other.invalid"
			}
			transport := &googleOriginalAddressHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}
