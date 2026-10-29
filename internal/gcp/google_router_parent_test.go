// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestGoogleRouterParentCustodyAndCanonicalEvidence(t *testing.T) {
	runApprovedStorageFactoryWithNetwork(t, nil, []string{"network"}, nil, func(t *testing.T, owner *approvedDeploymentOwnership, state *storageFactorySDKState, path string) {
		result, _, err := owner.createPrerequisites(context.Background(), false, false)
		if err != nil || result.provider == nil || len(result.Network.JSON()) == 0 {
			t.Fatal("real parent controller receipt", err)
		}
		if err := owner.manager.Stop(context.Background()); err != nil {
			t.Fatal("stop fixture renewal", err)
		}
		p := result.provider
		p.routerParents = result.Network
		c := owner.store.read
		// Factory setup uses a direct helper, while local SDK discovery exposes
		// read_test.go's stable dispatcher. Native identities require that actual
		// discovered runtime and its version, not the direct helper shortcut.
		runtime, err := discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
		dispatcher, statErr := os.Stat(filepath.Join(state.SDK, "fake-python"))
		if err != nil || statErr != nil || runtime.root != owner.store.runtime.root || runtime.pythonInfo == nil || !os.SameFile(runtime.pythonInfo, dispatcher) {
			t.Fatal("fixture dispatcher discovery", err, statErr)
		}
		owner.store.runtime = runtime
		raw, e := os.ReadFile(path)
		if e != nil || json.Unmarshal(raw, state) != nil {
			t.Fatal("fixture state")
		}
		beforeEvents, _ := json.Marshal(state.Events)
		network, e := json.Marshal(state.Network)
		if e != nil {
			t.Fatal("network fixture")
		}
		routes, e := json.Marshal(state.Routes)
		if e != nil {
			t.Fatal("route fixture")
		}
		operation := bytes.Clone(p.parent.response)
		baseline, e := p.routerDependenciesUncached(context.Background(), c.clock().Add(time.Minute))
		if e != nil {
			t.Fatal("legacy custody reference", e, p.stage)
		}
		originalProof := bytes.Clone(p.parentProof)
		parents := p.routerParents
		for _, fault := range []string{"none", "late parent", "late attachment", "late operation", "first denied", "late denied", "network denied", "malformed", "canceled", "expired", "parent proof", "custody absent", "child operation denied", "late child operation", "late child denied", "child subnet denied", "late child subnet", "late subnet denied", "first route denied", "late route drift", "late route denied", "late route cancel", "late route expiry", "late project"} {
			t.Run(fault, func(t *testing.T) {
				originalClock := c.clock
				now := originalClock()
				c.clock = func() time.Time { return now }
				defer func() { c.clock = originalClock }()
				p.parentProof = bytes.Clone(originalProof)
				p.routerParents = parents
				if fault == "parent proof" {
					p.parentProof = []byte(`{}`)
				}
				if fault == "custody absent" {
					p.routerParents = control.DeploymentPrivateNetworkEvidence{}
				}
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", p.parent.target.Account), identityProjectFixture, 200)
				base, opCalls, netCalls, childCalls, subnetCalls, routeCalls := r.base, 0, 0, 0, 0, 0
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				until := c.clock().Add(time.Minute)
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == "cloudresourcemanager.googleapis.com" && fault == "late project" && routeCalls == 2 {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
					}
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					if req.Method != http.MethodGet || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("unsafe parent request")
					}
					body, status := "", 200
					switch req.URL.Path {
					case "/compute/v1/projects/example-project/global/routes":
						routeCalls++
						var bodyTarget provisionedSubnetBody
						if json.Unmarshal(p.restore.submission.target.Body, &bodyTarget) != nil {
							t.Fatal("target fixture")
						}
						if req.URL.Query().Get("fields") != googleSubnetRoutesProjection || req.URL.Query().Get("filter") != googleSubnetRoutesFilter(bodyTarget.Network) || req.URL.Query().Get("maxResults") != "500" {
							t.Fatal("route scope")
						}
						body = `{"items":` + string(routes) + `}`
						if fault == "first route denied" {
							status = 403
						}
						if routeCalls == 2 {
							switch fault {
							case "late route drift":
								body = strings.Replace(body, `"id":"`+p.restore.proof.route.IncarnationID+`"`, `"id":"99999"`, 1)
							case "late route denied":
								status = 403
							case "late route cancel":
								cancel()
							case "late route expiry":
								now = until
							}
						}
					case "/compute/v1/projects/example-project/global/operations/" + p.parent.operationName:
						opCalls++
						body = string(operation)
						if req.URL.Query().Get("fields") != submittedNetworkOperationFields {
							t.Fatal("operation projection")
						}
						if opCalls == 1 && fault == "first denied" {
							status = 403
						}
						if opCalls == 2 {
							if fault == "late operation" {
								body = strings.Replace(body, `"id":"9001"`, `"id":"9999"`, 1)
							}
							if fault == "late denied" {
								status = 403
							}
						}
					case "/compute/v1/projects/example-project/global/networks/" + p.parent.networkID:
						netCalls++
						body = string(network)
						if req.URL.Query().Get("fields") != googleOriginalNetworkFields {
							t.Fatal("network projection")
						}
						if netCalls == 2 {
							if fault == "late parent" {
								body = strings.Replace(body, `"id":"2001"`, `"id":"2999"`, 1)
							}
							if fault == "late attachment" {
								body = strings.Replace(body, p.restore.submission.subnetName, "foreign-subnet", 1)
							}
							if fault == "malformed" {
								body = "{"
							}
						}
						if fault == "network denied" {
							status = 403
						}
					case "/compute/v1/projects/example-project/regions/" + p.primary.submission.target.Region + "/operations/" + p.primary.submission.operationName,
						"/compute/v1/projects/example-project/regions/" + p.restore.submission.target.Region + "/operations/" + p.restore.submission.operationName:
						childCalls++
						if req.URL.Query().Get("fields") != googleRegionalOperationFields {
							t.Fatal("child operation projection")
						}
						child := p.primary
						if strings.HasSuffix(req.URL.Path, "/"+p.restore.submission.operationName) {
							child = p.restore
						}
						body = strings.Replace(string(child.proof.operation), `"error":null,`, "", 1)
						if childCalls == 3 && fault == "late child operation" {
							body = strings.Replace(body, `"id":"`+child.submission.operationID+`"`, `"id":"99999"`, 1)
						}
						if fault == "child operation denied" || (childCalls == 3 && fault == "late child denied") {
							status = 403
						}
					case "/compute/v1/projects/example-project/regions/" + p.primary.submission.target.Region + "/subnetworks/" + p.primary.submission.subnetID,
						"/compute/v1/projects/example-project/regions/" + p.restore.submission.target.Region + "/subnetworks/" + p.restore.submission.subnetID:
						subnetCalls++
						if req.URL.Query().Get("fields") != googleOriginalSubnetFields {
							t.Fatal("child subnet projection")
						}
						child := p.primary
						if strings.HasSuffix(req.URL.Path, "/"+p.restore.submission.subnetID) {
							child = p.restore
						}
						body = string(child.proof.subnet)
						if subnetCalls == 3 && fault == "late child subnet" {
							body = strings.Replace(body, `"id":"`+child.submission.subnetID+`"`, `"id":"99999"`, 1)
						}
						if fault == "child subnet denied" || (subnetCalls == 3 && fault == "late subnet denied") {
							status = 403
						}
					default:
						t.Fatal("unscoped parent request")
					}
					if status != 200 {
						body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				c.googleIdentity = r
				c.reuseIdentities()
				if fault == "expired" {
					until = c.clock()
				}
				if fault == "canceled" {
					cancel()
				}
				got, e := p.routerDependenciesUncached(ctx, until)
				if fault == "none" {
					if e != nil || !bytes.Equal(got, baseline) {
						t.Fatal("canonical custody changed", e, p.stage)
					}
				} else if e == nil || len(got) != 0 || strings.Contains(e.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("unsafe custody", e, p.stage)
				}
				wantOp, wantNet := 2, 2
				switch fault {
				case "canceled", "expired", "custody absent":
					wantOp, wantNet = 0, 0
				case "first denied", "parent proof", "child operation denied", "child subnet denied":
					wantOp, wantNet = 1, 0
				case "late operation", "late denied", "late child operation", "late child denied", "late child subnet", "late subnet denied":
					wantNet = 1
				case "network denied", "first route denied":
					wantOp, wantNet = 1, 1
				}
				if fault == "none" && childCalls != 4 {
					t.Fatal("child operations not freshly bracketed", childCalls)
				}
				if fault == "child operation denied" && childCalls != 1 {
					t.Fatal("child denial retried", childCalls)
				}
				if fault == "none" && subnetCalls != 4 {
					t.Fatal("child subnets not freshly bracketed", subnetCalls)
				}
				if fault == "child subnet denied" && subnetCalls != 1 {
					t.Fatal("subnet denial retried", subnetCalls)
				}
				if (fault == "none" || strings.HasPrefix(fault, "late route") || fault == "late project") && routeCalls != 2 {
					t.Fatal("routes reused", routeCalls)
				}
				if fault == "first route denied" && routeCalls != 1 {
					t.Fatal("route denial retried")
				}
				if opCalls != wantOp || netCalls != wantNet {
					t.Fatal("parent cached or retried", opCalls, netCalls)
				}
			})
		}
		c.googleIdentity = nil
		p.parentProof = originalProof
		p.routerParents = parents
		raw, e = os.ReadFile(path)
		if e != nil || json.Unmarshal(raw, state) != nil {
			t.Fatal("final fixture state")
		}
		afterEvents, _ := json.Marshal(state.Events)
		if !bytes.Equal(beforeEvents, afterEvents) {
			t.Fatal("readback mutated provider")
		}
	})
}
