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

func TestGoogleAddressRouterOperationCustody(t *testing.T) {
	runApprovedStorageFactoryWithNetwork(t, nil, []string{"network-egress"}, nil, func(t *testing.T, owner *approvedDeploymentOwnership, state *storageFactorySDKState, path string) {
		result, _, err := owner.createPrerequisites(context.Background(), true, false)
		if err != nil || result.provider == nil || len(result.Router.JSON()) == 0 || len(result.Address.JSON()) == 0 {
			t.Fatal("real router controller custody", err)
		}
		if err := owner.manager.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		p := result.provider
		c := owner.store.read
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, state) != nil {
			t.Fatal("provider fixture")
		}
		beforeEvents, _ := json.Marshal(state.Events)
		operation := bytes.Clone(p.routerOperation)
		readback := bytes.Clone(p.routerReadback)
		custody := p.addressRouter
		baseline, err := p.addressDependenciesUncached(context.Background(), c.clock().Add(time.Minute))
		if err != nil || !bytes.Equal(baseline, readback) {
			t.Fatal("legacy reference", err, p.stage)
		}
		// Keep the authentic readback cache populated by the controller. This tests
		// the existing cached-readback path, not fabricated ownership evidence.
		for _, fault := range []string{"none", "id", "target", "region", "denied", "unknown", "canceled", "expired", "custody absent", "saved operation", "saved proof"} {
			t.Run(fault, func(t *testing.T) {
				p.routerOperation = bytes.Clone(operation)
				p.routerReadback = bytes.Clone(readback)
				p.addressRouter = custody
				if fault == "custody absent" {
					p.addressRouter = control.DeploymentRouterEvidence{}
				}
				if fault == "saved operation" {
					p.routerOperation = []byte(`{}`)
				}
				if fault == "saved proof" {
					p.routerReadback = []byte(`{}`)
				}
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", p.routerTarget.Account), identityProjectFixture, 200)
				base, calls := r.base, 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/regions/"+p.routerTarget.Region+"/operations/"+p.routerSubmission.operationName || req.URL.Query().Get("fields") != googleRegionalOperationFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("unscoped router operation read")
					}
					body, status := string(operation), 200
					switch fault {
					case "id":
						body = replacedOperationField(t, body, "id", p.routerSubmission.operationID)
					case "target":
						body = replacedOperationField(t, body, "targetId", p.routerSubmission.routerID)
					case "region":
						body = strings.ReplaceAll(body, "us-central1", "us-east1")
					case "unknown":
						body = `{"unknown":true,` + body[1:]
					case "denied":
						status, body = 403, `{"error":{"message":"SYNTHETIC_SECRET"}}`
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
				got, err := p.addressDependenciesUncached(ctx, until)
				if fault == "none" {
					if err != nil || !bytes.Equal(got, baseline) {
						t.Fatal("canonical router dependency changed", err, p.stage)
					}
				} else if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("unsafe router dependency", err, p.stage)
				}
				want := 1
				if fault == "canceled" || fault == "custody absent" {
					want = 0
				}
				if calls != want {
					t.Fatal("operation reused or retried", calls, want)
				}
			})
		}
		c.googleIdentity = nil
		p.routerOperation, p.routerReadback, p.addressRouter = operation, readback, custody
		raw, err = os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, state) != nil {
			t.Fatal("final provider fixture")
		}
		afterEvents, _ := json.Marshal(state.Events)
		if !bytes.Equal(beforeEvents, afterEvents) {
			t.Fatal("observation mutated provider")
		}
	})
}

// replacedOperationField substitutes one recorded identifier regardless of the
// recorded JSON layout, failing the test if the field does not hold it.
func replacedOperationField(t *testing.T, body, field, want string) string {
	t.Helper()
	var op map[string]any
	if json.Unmarshal([]byte(body), &op) != nil || op[field] != want {
		t.Fatal("operation fixture lacks", field)
	}
	op[field] = "99999"
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
