// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleSubnetParentCanonicalAndFresh(t *testing.T) {
	parent, op, bare, child := subnetParentFixture(t)
	attached := strings.Replace(bare, `"id":`, `"subnetworks":["https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/subnetworks/ctrldb-example-subnet"],"id":`, 1)
	makeClient := func(withChild bool) (*ReadClient, string) {
		c, sdk := testReadClient(t, "valid", 30*time.Second)
		c.evidenceTTL = 30 * time.Second
		if e := os.Mkdir(filepath.Join(sdk, "responses"), 0700); e != nil {
			t.Fatal(e)
		}
		network := bare
		if withChild {
			network = attached
		}
		scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", op, op)
		scriptResponseSequence(t, sdk, "compute_networks_describe_2001", network, network, network)
		scriptResponseSequence(t, sdk, "compute_networks_subnets_describe_5001", string(child.proof.subnet), string(child.proof.subnet))
		return c, sdk
	}
	baseline := map[bool]subnetParentReadback{}
	for _, withChild := range []bool{false, true} {
		c, _ := makeClient(withChild)
		var children []subnetParentAttachment
		if withChild {
			children = []subnetParentAttachment{child}
		}
		proof, e := c.observeSubnetParent(context.Background(), parent, children, fixedClock().Add(30*time.Second))
		if e != nil {
			t.Fatal("legacy reference", e)
		}
		baseline[withChild] = proof
	}
	for _, fault := range []string{"none", "no child", "late parent", "late attachment", "third parent", "late operation", "late denied", "network denied", "child drift", "late child drift", "child denied", "stale proof", "wrong parent", "canceled", "expiry"} {
		t.Run(fault, func(t *testing.T) {
			withChild := fault != "no child"
			c, sdk := makeClient(withChild)
			children := []subnetParentAttachment{child}
			network := attached
			if !withChild {
				children = nil
				network = bare
			}
			if fault == "stale proof" {
				children[0].proof.validUntil = fixedClock()
			}
			if fault == "wrong parent" {
				children[0].submission.target.NetworkID = "2999"
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", parent.target.Account), identityProjectFixture, 200)
			base, netCalls, opCalls, childCalls := r.base, 0, 0, 0
			now := fixedClock()
			c.clock = func() time.Time { return now }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != http.MethodGet || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unsafe parent request")
				}
				raw, status := "", 200
				switch req.URL.Path {
				case "/compute/v1/projects/example-project/global/operations/operation-example":
					opCalls++
					if req.URL.Query().Get("fields") != submittedNetworkOperationFields {
						t.Fatal("operation fields")
					}
					raw = op
					if opCalls == 2 {
						switch fault {
						case "late operation":
							raw = strings.Replace(raw, `"id":"3001"`, `"id":"3999"`, 1)
						case "late denied":
							status = 403
							raw = `{"error":{"message":"SYNTHETIC_SECRET"}}`
						}
					}
				case "/compute/v1/projects/example-project/global/networks/2001":
					netCalls++
					if req.URL.Query().Get("fields") != googleOriginalNetworkFields {
						t.Fatal("network fields")
					}
					raw = network
					if netCalls == 2 && fault == "late attachment" {
						raw = strings.Replace(raw, "ctrldb-example-subnet", "foreign-subnet", 1)
					}
					if (netCalls == 2 && fault == "late parent") || (netCalls == 3 && fault == "third parent") {
						raw = strings.Replace(raw, `"id":"2001"`, `"id":"2999"`, 1)
					}
					if fault == "network denied" {
						status = 403
						raw = `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
					if netCalls == 2 && fault == "expiry" {
						now = now.Add(c.evidenceTTL)
					}
				case "/compute/v1/projects/example-project/regions/us-central1/subnetworks/5001":
					childCalls++
					if req.URL.Query().Get("fields") != googleOriginalSubnetFields {
						t.Fatal("child fields")
					}
					raw = string(child.proof.subnet)
					if (childCalls == 1 && fault == "child drift") || (childCalls == 2 && fault == "late child drift") {
						raw = strings.Replace(raw, `"id":"5001"`, `"id":"5999"`, 1)
					}
					if fault == "child denied" {
						status, raw = 403, `{"error":{"message":"SYNTHETIC_SECRET"}}`
					}
				default:
					t.Fatal("unscoped parent request")
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			got, e := c.observeSubnetParent(ctx, parent, children, fixedClock().Add(30*time.Second))
			want := baseline[withChild]
			if fault == "none" || fault == "no child" {
				if e != nil || !bytes.Equal(got.operation, want.operation) || !bytes.Equal(got.network, want.network) || !bytes.Equal(got.subnet, want.subnet) || got.projectNumber != want.projectNumber || !got.observedAt.Equal(want.observedAt) || !got.validUntil.Equal(want.validUntil) {
					t.Fatal("canonical parent proof changed", e)
				}
			} else {
				if e == nil || !got.observedAt.IsZero() || !got.validUntil.IsZero() || strings.Contains(e.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("unsafe parent proof", e)
				}
				if fault != "stale proof" && fault != "wrong parent" && fault != "canceled" && !bytes.Equal(got.operation, want.operation) {
					t.Fatal("original operation evidence lost")
				}
			}
			expectedNet, expectedOp := 3, 2
			switch fault {
			case "stale proof", "wrong parent", "canceled":
				expectedNet, expectedOp = 0, 0
			case "network denied", "child drift", "child denied":
				expectedNet, expectedOp = 1, 1
			case "late parent", "late attachment", "expiry", "late child drift":
				expectedNet, expectedOp = 2, 1
			case "third parent":
				expectedOp = 1
			}
			if netCalls != expectedNet || opCalls != expectedOp {
				t.Fatal("parent reused or retried", netCalls, opCalls)
			}
			log := strings.Join(commandLog(t, sdk), "\n")
			if strings.Contains(log, "subnets describe") || strings.Contains(log, "operations describe") || strings.Contains(log, "networks describe") || strings.Contains(log, " create ") || strings.Contains(log, " delete ") {
				t.Fatal("fallback or mutation")
			}
			if expectedOp == 0 && log != "" {
				t.Fatal("invalid input dispatched")
			}
			if fault == "none" && childCalls != 2 {
				t.Fatal("child not bracketed")
			}
			if fault == "no child" && childCalls != 0 {
				t.Fatal("unrequested child read")
			}
		})
	}
}
