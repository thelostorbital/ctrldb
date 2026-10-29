// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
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
		raw, e := os.ReadFile(path)
		if e != nil || json.Unmarshal(raw, state) != nil {
			t.Fatal("fixture state")
		}
		beforeEvents, _ := json.Marshal(state.Events)
		network, e := json.Marshal(state.Network)
		if e != nil {
			t.Fatal("network fixture")
		}
		operation := bytes.Clone(p.parent.response)
		baseline, e := p.routerDependenciesUncached(context.Background(), c.clock().Add(time.Minute))
		if e != nil {
			t.Fatal("legacy custody reference", e, p.stage)
		}
		originalProof := bytes.Clone(p.parentProof)
		parents := p.routerParents
		for _, fault := range []string{"none", "late parent", "late attachment", "late operation", "first denied", "late denied", "network denied", "malformed", "canceled", "expired", "parent proof", "custody absent", "child operation denied", "late child operation", "late child denied", "child subnet denied", "late child subnet", "late subnet denied"} {
			t.Run(fault, func(t *testing.T) {
				p.parentProof = bytes.Clone(originalProof)
				p.routerParents = parents
				if fault == "parent proof" {
					p.parentProof = []byte(`{}`)
				}
				if fault == "custody absent" {
					p.routerParents = control.DeploymentPrivateNetworkEvidence{}
				}
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", p.parent.target.Account), identityProjectFixture, 200)
				base, opCalls, netCalls, childCalls, subnetCalls := r.base, 0, 0, 0, 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					if req.Method != http.MethodGet || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("unsafe parent request")
					}
					body, status := "", 200
					switch req.URL.Path {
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
				until := c.clock().Add(time.Minute)
				if fault == "expired" {
					until = c.clock()
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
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
				case "network denied":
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
