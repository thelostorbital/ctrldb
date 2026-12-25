// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

// Serve the migrated pre-dispatch reads from the same original creation and
// resource fixtures used by the SDK path. The caller still owns all deletion
// operation and absence responses, including its late-failure injections.
func googleCleanupPreflightFixture(t *testing.T, claim *control.NetworkCleanupClaim, kind bootstrap.IntentKind, sdk string, next http.RoundTripper) (http.RoundTripper, func(bool)) {
	t.Helper()
	record, err := claim.Record()
	if err != nil {
		t.Fatal(err)
	}
	rows := func(key string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(sdk, "responses", key+".1"))
		if err != nil {
			t.Fatal(err)
		}
		return `{"items":` + string(raw) + `}`
	}
	type read struct {
		path, query, body string
	}
	var reads []read
	add := func(path, fields, selector, value, body string) {
		q := url.Values{"maxResults": {"500"}, "fields": {fields}}
		if selector != "" {
			q.Set(selector, value)
		}
		reads = append(reads, read{"/compute/v1/projects/example-project/" + path, q.Encode(), body})
	}
	scope := "global"
	if kind == bootstrap.IntentSubnet {
		scope = "regions/" + networkTestRegion
	}
	add(scope+"/operations", googleInsertionOperationsProjection, "filter", "id eq "+record.Resource.NetworkCreation.OperationID, rows("compute_operations_list"))
	if kind == bootstrap.IntentNetwork {
		network := record.Resource.ProviderID
		filter := googleSubnetRoutesFilter(network)
		add("global/routes", googleNetworkRoutesProjection, "filter", filter, rows("compute_routes_list"))
		add("aggregated/subnetworks", googleNetworkSubnetDependenciesProjection, "filter", filter, `{}`)
		add("aggregated/routers", googleNetworkRouterDependenciesProjection, "filter", filter, `{}`)
		add("global/firewalls", googleNetworkFirewallDependenciesProjection, "filter", filter, `{}`)
		add("global/operations", googleTargetPendingOperationsProjection, "filter", googleTargetPendingFilter(network), `{}`)
		add("global/networks", googleNamedNetworksProjection, "filter", googleNamedNetworksFilter(filepath.Base(network)), rows("compute_networks_list"))
	} else {
		add("global/routes", googleSubnetRoutesProjection, "filter", "id eq "+record.Resource.NetworkCreation.Routes[0].IncarnationID, rows("compute_routes_list"))
		add("aggregated/instances", googleSubnetWorkloadsProjection, "", "", `{}`)
		add("aggregated/addresses", googleSubnetAddressDependenciesProjection, "includeAllScopes", "true", `{}`)
		add("aggregated/forwardingRules", googleForwardingDependenciesProjection, "includeAllScopes", "true", `{}`)
		add("aggregated/routers", googleSubnetRouterDependenciesProjection, "includeAllScopes", "true", `{}`)
		add(scope+"/operations", "items(id),nextPageToken,warning(code)", "filter", googleNumericPendingFilter(record.Resource.NetworkCreation.IncarnationID), `{}`)
		add(scope+"/subnetworks", googleNamedSubnetsProjection, "filter", googleNamedSubnetsFilter(filepath.Base(record.Resource.ProviderID)), rows("compute_networks_subnets_list"))
	}
	calls := 0
	transport := identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" || calls == len(reads) {
			return next.RoundTrip(req)
		}
		want := reads[calls]
		if req.Method != http.MethodGet || req.URL.Path != want.path || req.URL.Query().Encode() != want.query || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Header.Get("Authorization") != "Bearer fictional-access" {
			t.Fatalf("cleanup preflight read %d has wrong scope, order or projection: %s %s?%s", calls, req.Method, req.URL.Path, req.URL.RawQuery)
		}
		calls++
		return inheritedRoleHTTPResponse(req, want.body, http.StatusOK), nil
	})
	return transport, func(accepted bool) {
		t.Helper()
		want := 0
		if accepted {
			want = len(reads)
		}
		if calls != want {
			t.Fatal("cleanup preflight did not preserve admission", calls, want)
		}
	}
}
