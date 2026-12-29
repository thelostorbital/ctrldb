// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func googleNetworkExpected(kind bootstrap.ResourceKind, name string) expectedNetworkResource {
	e := expectedNetworkResource{
		resource: bootstrap.DesiredResource{ID: "fixture-" + name, Kind: kind, Name: name, Project: "example-project", Permanence: bootstrap.PermanentSingleton, DesiredStateFingerprint: "fingerprint"},
		command:  commandContext{account: "operator@example.com", project: "example-project", region: "us-central1"},
		vpc:      "ctrldb-vpc", cidr: "10.10.0.0/24",
	}
	if kind == bootstrap.ResourceFirewall {
		e.firewall = networkFirewallSpec{name: name, network: "ctrldb-vpc", sourceRange: "35.235.240.0/20", targetTags: []string{"ctrldb-node"}, port: 22, description: "fixture firewall"}
	}
	return e
}

type googleNetworkCase struct {
	name, mode    string
	expected      expectedNetworkResource
	incarnation   string
	method, path  string
	body          string
	operationPath string
	resourcePath  string
}

// Expected requests are written out by hand from the pinned command sources.
func googleNetworkCases() []googleNetworkCase {
	network := googleNetworkExpected(bootstrap.ResourceNetwork, "ctrldb-vpc")
	description := networkOwnershipDescription(network.resource)
	link := "https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-vpc"
	base := "/compute/v1/projects/example-project"
	return []googleNetworkCase{
		{"network", googleNetworkInsert, network, "", "POST", base + "/global/networks",
			`{"name":"ctrldb-vpc","description":` + string(mustJSON(description)) + `,"autoCreateSubnetworks":false,"routingConfig":{"routingMode":"REGIONAL"}}`,
			base + "/global/operations/operation-1", base + "/global/networks/ctrldb-vpc"},
		{"subnetwork", googleNetworkInsert, googleNetworkExpected(bootstrap.ResourceSubnetwork, "ctrldb-subnet"), "", "POST", base + "/regions/us-central1/subnetworks",
			`{"name":"ctrldb-subnet","network":"` + link + `","ipCidrRange":"10.10.0.0/24","privateIpGoogleAccess":true}`,
			base + "/regions/us-central1/operations/operation-1", base + "/regions/us-central1/subnetworks/ctrldb-subnet"},
		{"router", googleNetworkInsert, googleNetworkExpected(bootstrap.ResourceRouter, "ctrldb-router"), "", "POST", base + "/regions/us-central1/routers",
			`{"name":"ctrldb-router","network":"` + link + `"}`,
			base + "/regions/us-central1/operations/operation-1", base + "/regions/us-central1/routers/ctrldb-router"},
		{"firewall", googleNetworkInsert, googleNetworkExpected(bootstrap.ResourceFirewall, "ctrldb-iap"), "", "POST", base + "/global/firewalls",
			`{"name":"ctrldb-iap","description":"fixture firewall","network":"` + link + `","allowed":[{"IPProtocol":"tcp","ports":["22"]}],"sourceRanges":["35.235.240.0/20"],"targetTags":["ctrldb-node"],"direction":"INGRESS","priority":1000}`,
			base + "/global/operations/operation-1", base + "/global/firewalls/ctrldb-iap"},
		{"network delete", googleNetworkDelete, network, "7777777777777777777", "DELETE", base + "/global/networks/7777777777777777777", "",
			base + "/global/operations/operation-1", ""},
		{"firewall delete", googleNetworkDelete, googleNetworkExpected(bootstrap.ResourceFirewall, "ctrldb-iap"), "7777777777777777777", "DELETE", base + "/global/firewalls/7777777777777777777", "",
			base + "/global/operations/operation-1", ""},
	}
}

func mustJSON(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}

func googleNetworkClientFixture(t *testing.T, handle func(*http.Request, []byte) (string, int)) (*NetworkClient, *[]string) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, seen := r.base, new([]string)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		var body []byte
		if req.Body != nil {
			body, _ = io.ReadAll(req.Body)
		}
		if req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("network mutation identity changed")
		}
		*seen = append(*seen, req.Method+" "+req.URL.Path+"?"+req.URL.RawQuery)
		raw, status := handle(req, body)
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	return &NetworkClient{googleIdentity: r, commandTimeout: 30 * time.Second, clock: time.Now}, seen
}

func TestGoogleNetworkMutationEveryKind(t *testing.T) {
	for _, tc := range googleNetworkCases() {
		t.Run(tc.name, func(t *testing.T) {
			created := `{"id":"8888888888888888888","name":"` + tc.expected.resource.Name + `","selfLink":"https://www.googleapis.com/compute/v1` + strings.TrimPrefix(tc.resourcePath, "/compute/v1") + `","creationTimestamp":"2026-11-30T00:00:00.000-08:00"}`
			polls := 0
			c, seen := googleNetworkClientFixture(t, func(req *http.Request, body []byte) (string, int) {
				switch {
				case req.Method == tc.method && req.URL.Path == tc.path:
					if req.URL.RawQuery != "" || (tc.body == "") != (len(body) == 0) || (tc.body != "" && !sameIAMWriteJSON(body, []byte(tc.body))) {
						t.Fatal("mutation request changed", string(body))
					}
					target := tc.incarnation
					if target == "" {
						target = "8888888888888888888"
					}
					return `{"name":"operation-1","targetId":"` + target + `","status":"RUNNING"}`, 200
				case req.Method == "GET" && req.URL.Path == tc.operationPath:
					polls++
					if polls < 2 {
						return `{"name":"operation-1","status":"RUNNING"}`, 200
					}
					return `{"name":"operation-1","status":"DONE"}`, 200
				case req.Method == "GET" && req.URL.Path == tc.resourcePath && tc.resourcePath != "":
					if req.URL.RawQuery != "fields=id%2Cname%2CselfLink%2CcreationTimestamp" {
						t.Fatal("creation projection changed")
					}
					return created, 200
				}
				t.Fatal("unexpected request", req.Method, req.URL.String())
				return "", 0
			})
			got, err := c.googleNetworkMutate(context.Background(), tc.mode, tc.expected, tc.incarnation)
			want := "[]"
			if tc.mode == googleNetworkInsert {
				want = "[" + created + "]"
			}
			if err != nil || string(got) != want || polls != 2 || (*seen)[0] != tc.method+" "+tc.path+"?" {
				t.Fatal("mutation, wait or result changed", err, string(got), *seen)
			}
			mutations := 0
			for _, s := range *seen {
				if strings.HasPrefix(s, tc.method+" "+tc.path+"?") {
					mutations++
				}
			}
			if mutations != 1 {
				t.Fatal("mutation repeated", *seen)
			}
		})
	}
}

func TestGoogleNetworkNATPatchesOnlyTheAppendedNAT(t *testing.T) {
	nat := googleNetworkExpected(bootstrap.ResourceNAT, "ctrldb-nat")
	router := `{"kind":"compute#router","id":"5555555555555555555","name":"ctrldb-router","network":"https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-vpc","region":"https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1","nats":[{"name":"existing","sourceSubnetworkIpRangesToNat":"ALL_SUBNETWORKS_ALL_IP_RANGES","natIpAllocateOption":"AUTO_ONLY"}]}`
	path := "/compute/v1/projects/example-project/regions/us-central1/routers/5555555555555555555"
	for _, mode := range []string{"ok", "operation error", "patch conflict", "unknown field"} {
		t.Run(mode, func(t *testing.T) {
			patches := 0
			c, seen := googleNetworkClientFixture(t, func(req *http.Request, body []byte) (string, int) {
				switch {
				case req.Method == "GET" && req.URL.Path == path:
					if mode == "unknown field" {
						// A field this client version cannot decode would be
						// erased by the patch; the write must not be sent.
						return strings.Replace(router, `"nats":`, `"futureRouterSetting":{"enabled":true},"nats":`, 1), 200
					}
					return router, 200
				case req.Method == "PATCH" && req.URL.Path == path:
					patches++
					var sent struct {
						Nats []json.RawMessage `json:"nats"`
					}
					if json.Unmarshal(body, &sent) != nil || len(sent.Nats) != 2 || !sameIAMWriteJSON(sent.Nats[1], []byte(`{"name":"ctrldb-nat","sourceSubnetworkIpRangesToNat":"ALL_SUBNETWORKS_ALL_IP_RANGES","natIpAllocateOption":"AUTO_ONLY"}`)) {
						t.Fatal("NAT patch changed", string(body))
					}
					if mode == "patch conflict" {
						return `{"error":{"code":412}}`, 412
					}
					return `{"name":"operation-2","targetId":"5555555555555555555","status":"RUNNING"}`, 200
				case req.Method == "GET" && req.URL.Path == "/compute/v1/projects/example-project/regions/us-central1/operations/operation-2":
					if mode == "operation error" {
						return `{"name":"operation-2","status":"DONE","error":{"errors":[{"code":"RESOURCE_NOT_READY"}]}}`, 200
					}
					return `{"name":"operation-2","status":"DONE"}`, 200
				}
				t.Fatal("unexpected request", req.Method, req.URL.String())
				return "", 0
			})
			got, err := c.googleNetworkMutate(context.Background(), googleNetworkNAT, nat, "5555555555555555555")
			if mode == "ok" {
				if err != nil || string(got) != "[]" || patches != 1 {
					t.Fatal("NAT creation changed", err, *seen)
				}
				return
			}
			wantPatches := 1
			if mode == "unknown field" {
				wantPatches = 0
			}
			if err == nil || got != nil || patches != wantPatches {
				t.Fatal("failed NAT accepted or retried", mode, *seen)
			}
		})
	}
}

func TestGoogleNetworkMutationFailuresAreFinal(t *testing.T) {
	for _, tc := range googleNetworkCases() {
		for _, status := range []int{400, 403, 404, 409, 412, 429, 500, 503} {
			mutations := 0
			c, _ := googleNetworkClientFixture(t, func(req *http.Request, body []byte) (string, int) {
				if req.Method == tc.method && req.URL.Path == tc.path {
					mutations++
					return `{"error":{"message":"SYNTHETIC"}}`, status
				}
				t.Fatal("request after failed mutation", req.URL.String())
				return "", 0
			})
			got, err := c.googleNetworkMutate(context.Background(), tc.mode, tc.expected, tc.incarnation)
			if err == nil || got != nil || mutations != 1 || strings.Contains(err.Error(), "SYNTHETIC") {
				t.Fatal("failed mutation accepted, retried or leaked", tc.name, status, mutations)
			}
		}
	}
}

func TestGoogleNetworkMutationRefusesBeforeDispatch(t *testing.T) {
	for name, fn := range map[string]func() (string, expectedNetworkResource, string){
		"bad cidr": func() (string, expectedNetworkResource, string) {
			e := googleNetworkExpected(bootstrap.ResourceSubnetwork, "ctrldb-subnet")
			e.cidr = "8.8.8.0/24"
			return googleNetworkInsert, e, ""
		},
		"firewall spec mismatch": func() (string, expectedNetworkResource, string) {
			e := googleNetworkExpected(bootstrap.ResourceFirewall, "ctrldb-iap")
			e.firewall.name = "other"
			return googleNetworkInsert, e, ""
		},
		"named deletion": func() (string, expectedNetworkResource, string) {
			return googleNetworkDelete, googleNetworkExpected(bootstrap.ResourceNetwork, "ctrldb-vpc"), "ctrldb-vpc"
		},
		"router deletion": func() (string, expectedNetworkResource, string) {
			return googleNetworkDelete, googleNetworkExpected(bootstrap.ResourceRouter, "ctrldb-router"), "7777777777777777777"
		},
		"NAT by name": func() (string, expectedNetworkResource, string) {
			return googleNetworkNAT, googleNetworkExpected(bootstrap.ResourceNAT, "ctrldb-nat"), "ctrldb-router"
		},
		"insert with id": func() (string, expectedNetworkResource, string) {
			return googleNetworkInsert, googleNetworkExpected(bootstrap.ResourceNetwork, "ctrldb-vpc"), "7777777777777777777"
		},
	} {
		t.Run(name, func(t *testing.T) {
			mode, expected, id := fn()
			calls := 0
			c, _ := googleNetworkClientFixture(t, func(*http.Request, []byte) (string, int) { calls++; return "{}", 200 })
			if got, err := c.googleNetworkMutate(context.Background(), mode, expected, id); err == nil || got != nil || calls != 0 {
				t.Fatal("unsafe network mutation dispatched", calls)
			}
		})
	}
}

// The transport refuses requests outside the plan's sequence.
func TestGoogleNetworkMutationTransportSequence(t *testing.T) {
	tc := googleNetworkCases()[0]
	plan, ok := googleNetworkPlanFor(tc.mode, tc.expected, tc.incarnation)
	if !ok {
		t.Fatal("fixture refused")
	}
	request := func(method, path, body string) *http.Request {
		req, _ := http.NewRequest(method, "https://compute.googleapis.com"+path, strings.NewReader(body))
		if body == "" {
			req.Body = http.NoBody
		}
		return req
	}
	calls := 0
	tr := &googleNetworkMutationHTTP{plan: plan, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"name":"operation-1","status":"DONE"}`)), Request: req}, nil
	})}
	for _, req := range []*http.Request{
		request("GET", tc.operationPath, ""),                                        // poll before mutation
		request("GET", tc.resourcePath, ""),                                         // read before mutation
		request("POST", tc.path, strings.Replace(tc.body, "REGIONAL", "GLOBAL", 1)), // altered body
		request("POST", "/compute/v1/projects/other-project/global/networks", tc.body),
	} {
		if res, err := tr.RoundTrip(req); err == nil || res != nil {
			t.Fatal("out-of-plan request admitted", req.Method, req.URL.Path)
		}
	}
	if calls != 0 {
		t.Fatal("refused request reached the provider", calls)
	}
	if res, err := tr.RoundTrip(request("POST", tc.path, tc.body)); err != nil || res == nil {
		t.Fatal("planned mutation refused", err)
	}
	if res, err := tr.RoundTrip(request("POST", tc.path, tc.body)); err == nil || res != nil || calls != 1 {
		t.Fatal("second mutation admitted", calls)
	}
	if res, err := tr.RoundTrip(request("GET", "/compute/v1/projects/example-project/global/operations/operation-9", "")); err == nil || res != nil {
		t.Fatal("foreign operation poll admitted")
	}
}
