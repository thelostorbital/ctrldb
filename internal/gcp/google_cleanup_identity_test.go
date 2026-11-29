// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestNetworkClientExplicitGoogleCredentials(t *testing.T) {
	options := NetworkClientOptions{GcloudPath: readHelperExecutable(t), SearchPath: "/usr/bin:/bin", Home: t.TempDir(), CloudSDKConfig: t.TempDir(), Locale: "C.UTF-8", CommandTimeout: time.Second, Clock: fixedClock}
	options.GoogleCredentialsFile = "relative.json"
	if _, err := NewNetworkClient(options); err == nil {
		t.Fatal("relative credentials accepted")
	}
	options.GoogleCredentialsFile = filepath.Join(t.TempDir(), "missing-adc.json")
	client, err := NewNetworkClient(options)
	if err != nil || client.googleIdentity == nil || client.googleIdentity.filename != options.GoogleCredentialsFile {
		t.Fatal("explicit credential selection lost", err)
	}
	options.GoogleCredentialsFile = ""
	client, err = NewNetworkClient(options)
	if err != nil || client.googleIdentity != nil {
		t.Fatal("implicit credential switch", err)
	}
}

func TestGoogleClaimedCleanupIdentity(t *testing.T) {
	for _, kind := range []bootstrap.IntentKind{bootstrap.IntentNetwork, bootstrap.IntentSubnet} {
		t.Run(string(kind), func(t *testing.T) {
			for _, fault := range []string{"none", "account", "project", "denied", "missing"} {
				t.Run(fault, func(t *testing.T) {
					claim, target, now, _ := durableCleanupKindFixture(t, kind)
					var client *NetworkClient
					var sdk, calls string
					if kind == bootstrap.IntentNetwork {
						client, sdk, calls = networkCleanupProcessFixture(t, claim, now, false)
					} else {
						client, sdk, calls = subnetCleanupProcessFixture(t, claim, now, "success")
					}
					user := strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account)
					project, status := identityProjectFixture, 200
					if fault == "account" {
						user = identityUserFixture
					}
					if fault == "project" {
						project = strings.ReplaceAll(project, "example-project", "foreign-project")
					}
					if fault == "denied" {
						status = 403
						project = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
					r, counts := identityReaderFixture(t, user, project, status)
					selected, err := NewNetworkClient(NetworkClientOptions{GoogleCredentialsFile: r.filename, GcloudPath: client.executable, SearchPath: "/usr/bin:/bin", Home: t.TempDir(), CloudSDKConfig: sdk, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, Clock: client.clock})
					if err != nil {
						t.Fatal(err)
					}
					// Keep the constructor-selected credential file; intercept only HTTP.
					selected.googleIdentity.base, selected.googleIdentity.closeIdle = r.base, r.closeIdle
					if fault == "missing" {
						if err := os.Remove(r.filename); err != nil {
							t.Fatal(err)
						}
					}
					operation, err := os.ReadFile(filepath.Join(sdk, "responses", "compute_operations_describe_operation-deletion"))
					if err != nil {
						t.Fatal(err)
					}
					base, operations := selected.googleIdentity.base, 0
					// The numeric delete itself uses the official client; the
					// emulation answers it from the fixture's delete program.
					deletes := &gcloudEmulation{t: t, config: sdk}
					selected.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Host == "compute.googleapis.com" && req.Method == http.MethodDelete {
							return deletes.RoundTrip(req)
						}
						if req.URL.Host != "compute.googleapis.com" {
							return base.RoundTrip(req)
						}
						if req.URL.Path == "/compute/v1/projects/example-project/aggregated/subnetworks" {
							return inheritedRoleHTTPResponse(req, `{}`, 200), nil
						}
						if req.URL.Path == "/compute/v1/projects/example-project/global/routes" {
							if req.Method != "GET" || req.URL.Query().Get("fields") != googleRouteInventoryProjection {
								t.Fatal("unbound cleanup route inventory")
							}
							return inheritedRoleHTTPResponse(req, `{}`, 200), nil
						}
						if req.URL.Path == "/compute/v1/projects/example-project/global/networks" {
							if kind != bootstrap.IntentNetwork || req.Method != "GET" || req.URL.Query().Get("fields") != googleNetworkInventoryProjection {
								t.Fatal("unbound cleanup network inventory")
							}
							return inheritedRoleHTTPResponse(req, `{}`, 200), nil
						}
						operations++
						scope := "/global/"
						if kind == bootstrap.IntentSubnet {
							scope = "/regions/" + networkTestRegion + "/"
						}
						if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project"+scope+"operations/operation-deletion" || req.Header.Get("X-Goog-User-Project") != "example-project" {
							t.Fatal("unbound cleanup operation")
						}
						return inheritedRoleHTTPResponse(req, string(operation), 200), nil
					})
					transport, checkPreflight := googleCleanupPreflightFixture(t, claim, kind, sdk, selected.googleIdentity.base)
					selected.googleIdentity.base = transport
					result, err := selected.CompensateNetworkClaim(context.Background(), claim, target)
					checkPreflight(fault == "none")
					if fault == "none" {
						if err != nil || !result.VerifiedAbsent || result.Deletion == nil || result.SubmissionRef.Descriptor.Generation == 0 || result.ResultRef.Descriptor.Generation == 0 || operations != 1 || counts[2] < 2 {
							t.Fatal("Go identity cleanup failed", err, operations, *counts)
						}
						raw, readErr := os.ReadFile(calls)
						if readErr != nil || strings.Count(string(raw), `"requestId":"`+mustCleanupRequestID(t, claim)+`"`) != 1 {
							t.Fatal("mutation dispatch changed", readErr)
						}
						for _, call := range commandLog(t, sdk) {
							if strings.Contains(call, "compute operations describe") {
								t.Fatal("legacy operation fallback")
							}
						}
					} else {
						if err == nil || result.VerifiedAbsent || result.Deletion != nil || result.SubmissionRef.Descriptor.Generation != 0 || result.ResultRef.Descriptor.Generation != 0 || operations != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
							t.Fatal("identity rejection crossed dispatch boundary", err)
						}
						if _, statErr := os.Stat(calls); !os.IsNotExist(statErr) {
							t.Fatal("identity failure dispatched SDK mutation", statErr)
						}
						if fault != "missing" && counts[1] == 0 {
							t.Fatal("identity path not reached")
						}
					}
				})
			}
		})
	}
}
