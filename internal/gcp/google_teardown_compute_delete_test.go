// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// Each recorded Compute kind is deleted through its official client with the
// exact request the pinned SDK program sent: numeric identity, recorded
// location, the recorded request ID and nothing else.
func TestGoogleTeardownComputeDeleteEveryKind(t *testing.T) {
	const id, requestID = "9007199254740995", "11111111-1111-4111-8111-111111111111"
	cases := []struct{ kind, scope, method, path, query string }{
		{"compute-firewall", "", "DELETE", "/compute/v1/projects/example-project/global/firewalls/" + id, "requestId=" + requestID},
		{"compute-network", "", "DELETE", "/compute/v1/projects/example-project/global/networks/" + id, "requestId=" + requestID},
		{"compute-address", "us-central1", "DELETE", "/compute/v1/projects/example-project/regions/us-central1/addresses/" + id, "requestId=" + requestID},
		{"compute-router", "us-central1", "DELETE", "/compute/v1/projects/example-project/regions/us-central1/routers/" + id, "requestId=" + requestID},
		{"compute-subnetwork", "us-central1", "DELETE", "/compute/v1/projects/example-project/regions/us-central1/subnetworks/" + id, "requestId=" + requestID},
		{"compute-instance", "us-central1-a", "DELETE", "/compute/v1/projects/example-project/zones/us-central1-a/instances/" + id, "requestId=" + requestID},
		{"compute-disk", "us-central1-a", "DELETE", "/compute/v1/projects/example-project/zones/us-central1-a/disks/" + id, "requestId=" + requestID},
		{"compute-instance-protection", "us-central1-a", "POST", "/compute/v1/projects/example-project/zones/us-central1-a/instances/" + id + "/setDeletionProtection", "deletionProtection=false&requestId=" + requestID},
	}
	if len(cases) != len(teardownComputeScope) {
		t.Fatal("a Compute teardown kind has no reviewed request")
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			target := teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: tc.kind, Name: id, Scope: tc.scope, RequestID: requestID}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				deadline, ok := req.Context().Deadline()
				if !ok || time.Until(deadline) > 20*time.Second || req.Method != tc.method || req.URL.EscapedPath() != tc.path || req.URL.RawQuery != tc.query || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || (req.Body != nil && req.Body != http.NoBody) {
					t.Fatal("unbound mutation request", req.Method, req.URL.String())
				}
				return inheritedRoleHTTPResponse(req, teardownFirewallDeleteFixture, 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			version := mutationVersion([]string{"network"})
			got, err := c.deleteTeardownResource(context.Background(), runtime, target)
			want, _ := googleTeardownDeleteOperationJSON([]byte(teardownFirewallDeleteFixture))
			if err != nil || string(got) != string(want) || calls != 1 || len(commandLog(t, sdk)) != before || mutationVersion([]string{"network"}) != version+1 {
				t.Fatal("mutation, journal response, fallback or invalidation changed", err, calls)
			}
			// A wrong location for the kind is refused before any request.
			wrong := target
			switch tc.scope {
			case "":
				wrong.Scope = "us-central1"
			case "us-central1":
				wrong.Scope = "us-central1-a"
			default:
				wrong.Scope = "us-central1"
			}
			if raw, err := c.deleteTeardownResource(context.Background(), runtime, wrong); err == nil || len(raw) != 0 || calls != 1 || len(commandLog(t, sdk)) != before {
				t.Fatal("mislocated target dispatched or fell back", calls)
			}
		})
	}
}

// Kinds outside Compute keep their explicit SDK program and never build a
// Compute request.
func TestGoogleTeardownComputeRequestRefusesOtherKinds(t *testing.T) {
	for _, target := range []teardownTarget{
		{Account: "operator@example.com", Project: "example-project", Kind: "secret", Name: "fixture-secret", Etag: `"abc"`},
		{Account: "operator@example.com", Project: "example-project", Kind: "service-account", Name: "123456789012345678901"},
		{Account: "operator@example.com", Project: "example-project", Kind: "compute-operation", Name: "operation-fixture"},
	} {
		if _, ok := googleTeardownComputeRequestFor(target); ok {
			t.Fatal("non-Compute kind admitted", target.Kind)
		}
	}
}
