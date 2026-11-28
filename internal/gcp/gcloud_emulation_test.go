// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// gcloudEmulation serves official Google API requests from the fixture gcloud
// of one SDK config. Each request is translated to the gcloud command the
// legacy transport ran for the same operation and answered by the same
// in-process fixture (scripted responses, scenarios and command log), so a
// unit test's provider data applies unchanged to the Go-client transport.
//
// A request without a translation is recorded and fails the test; a nonzero
// fixture exit is reported as an HTTP error, never as data.
type gcloudEmulation struct {
	t         *testing.T
	config    string
	mu        sync.Mutex
	unhandled []string
	requests  []*http.Request
	routes    []gcloudEmulationRoute
}

// sent returns every API request production sent, in order.
func (e *gcloudEmulation) sent() []*http.Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]*http.Request(nil), e.requests...)
}

type gcloudEmulationRoute struct {
	method string
	host   *regexp.Regexp
	path   *regexp.Regexp
	// argv returns the gcloud command; wrap converts its JSON output to the
	// API response body.
	argv func(match []string, r *http.Request) []string
	wrap func(output []byte) (any, error)
}

// attachGcloudEmulation selects the production ADC boundary for a unit-test
// client whose provider data lives in the fixture gcloud config.
func attachGcloudEmulation(t *testing.T, c *ReadClient, config string) *gcloudEmulation {
	t.Helper()
	e := &gcloudEmulation{t: t, config: config}
	e.register()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "")
	filename := filepath.Join(t.TempDir(), "adc.json")
	if err := os.WriteFile(filename, []byte(identityADCFixture), 0600); err != nil {
		t.Fatal(err)
	}
	c.googleIdentity = &googleIdentityReader{filename: filename, base: e, closeIdle: func() {}}
	t.Cleanup(func() { e.requireHandled(t) })
	return e
}

func (e *gcloudEmulation) route(method, host, path string, argv func([]string, *http.Request) []string, wrap func([]byte) (any, error)) {
	e.routes = append(e.routes, gcloudEmulationRoute{method, regexp.MustCompile("^" + strings.ReplaceAll(host, ".", `\.`) + "$"), regexp.MustCompile("^" + path + "$"), argv, wrap})
}

func fixedArgv(args ...string) func([]string, *http.Request) []string {
	return func([]string, *http.Request) []string { return args }
}

// gcloudItems wraps a gcloud list (a JSON array) in the API's list envelope.
func gcloudItems(field string) func([]byte) (any, error) {
	return func(output []byte) (any, error) {
		var items []json.RawMessage
		if err := json.Unmarshal(output, &items); err != nil {
			return nil, err
		}
		if len(items) == 0 {
			return map[string]any{}, nil
		}
		return map[string]any{field: items}, nil
	}
}

// gcloudAggregated groups a gcloud list into an aggregatedList response keyed
// by each item's region or zone scope.
func gcloudAggregated(collection string) func([]byte) (any, error) {
	return func(output []byte) (any, error) {
		var items []map[string]any
		if err := json.Unmarshal(output, &items); err != nil {
			return nil, err
		}
		scopes := map[string]map[string]any{}
		for _, item := range items {
			scope := "global"
			for _, field := range []string{"region", "zone"} {
				if link, ok := item[field].(string); ok && link != "" {
					scope = field + "s/" + link[strings.LastIndex(link, "/")+1:]
				}
			}
			if scopes[scope] == nil {
				scopes[scope] = map[string]any{collection: []any{}}
			}
			scopes[scope][collection] = append(scopes[scope][collection].([]any), item)
		}
		return map[string]any{"items": scopes}, nil
	}
}

func gcloudObject(output []byte) (any, error) {
	var object json.RawMessage
	if err := json.Unmarshal(output, &object); err != nil {
		return nil, err
	}
	return object, nil
}

func (e *gcloudEmulation) register() {
	const compute = `/compute/v1/projects/([a-z0-9-]+)`
	e.route(http.MethodGet, "www.googleapis.com", `/oauth2/v2/userinfo`, fixedArgv("auth", "list"), func(output []byte) (any, error) {
		var accounts []struct{ Account string }
		if err := json.Unmarshal(output, &accounts); err != nil || len(accounts) == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return map[string]any{"email": accounts[0].Account, "verified_email": true}, nil
	})
	e.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v1/projects/([a-z0-9-]+)`, fixedArgv("projects", "describe"), gcloudObject)
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/regions`, fixedArgv("compute", "regions", "list"), gcloudItems("items"))
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/zones`, fixedArgv("compute", "zones", "list"), gcloudItems("items"))
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/zones/([a-z0-9-]+)/machineTypes`, func(m []string, _ *http.Request) []string {
		return []string{"compute", "machine-types", "list", "--zones=" + m[2]}
	}, gcloudItems("items"))
	for collection, args := range map[string][]string{
		"subnetworks": {"compute", "networks", "subnets", "list"}, "routers": {"compute", "routers", "list"},
		"instances": {"compute", "instances", "list"}, "disks": {"compute", "disks", "list"},
		"addresses": {"compute", "addresses", "list"}, "resourcePolicies": {"compute", "resource-policies", "list"},
	} {
		e.route(http.MethodGet, "compute.googleapis.com", compute+`/aggregated/`+collection, fixedArgv(args...), gcloudAggregated(collection))
	}
	for collection, args := range map[string][]string{
		"networks": {"compute", "networks", "list"}, "firewalls": {"compute", "firewall-rules", "list"},
		"snapshots": {"compute", "snapshots", "list"},
	} {
		e.route(http.MethodGet, "compute.googleapis.com", compute+`/global/`+collection, fixedArgv(args...), gcloudItems("items"))
	}
	e.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+)/serviceAccounts`, fixedArgv("iam", "service-accounts", "list"), gcloudItems("accounts"))
	e.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+)/roles`, fixedArgv("iam", "roles", "list"), gcloudItems("roles"))
	e.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b`, fixedArgv("storage", "buckets", "list"), func(output []byte) (any, error) {
		// gcloud storage prints int64 fields as numbers; the JSON API sends
		// them as decimal strings. Keep the exact digits.
		decoder := json.NewDecoder(strings.NewReader(string(output)))
		decoder.UseNumber()
		var items []map[string]any
		if err := decoder.Decode(&items); err != nil {
			return nil, err
		}
		for _, item := range items {
			for _, field := range []string{"generation", "metageneration", "projectNumber"} {
				if n, ok := item[field].(json.Number); ok {
					item[field] = n.String()
				}
			}
		}
		if len(items) == 0 {
			return map[string]any{}, nil
		}
		return map[string]any{"items": items}, nil
	})
	e.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets`, fixedArgv("secrets", "list"), gcloudItems("secrets"))
	e.route(http.MethodGet, "[a-z0-9-]+-run.googleapis.com", `/apis/run.googleapis.com/v1/namespaces/([a-z0-9-]+)/jobs`, fixedArgv("run", "jobs", "list"), gcloudItems("items"))
	e.route(http.MethodGet, "cloudscheduler.googleapis.com", `/v1/projects/([a-z0-9-]+)/locations/([a-z0-9-]+)/jobs`, fixedArgv("scheduler", "jobs", "list"), gcloudItems("jobs"))
	e.route(http.MethodGet, "serviceusage.googleapis.com", `/v1/projects/([0-9a-z-]+)/services`, fixedArgv("services", "list"), func(output []byte) (any, error) {
		var rows []map[string]any
		if err := json.Unmarshal(output, &rows); err != nil {
			return nil, err
		}
		for _, row := range rows {
			if config, ok := row["config"].(map[string]any); ok {
				row["name"] = "projects/123456789/services/" + config["name"].(string)
				row["parent"] = "projects/123456789"
			}
		}
		if len(rows) == 0 {
			return map[string]any{}, nil
		}
		return map[string]any{"services": rows}, nil
	})
}

func (e *gcloudEmulation) RoundTrip(r *http.Request) (*http.Response, error) {
	respond := func(status int, body any) (*http.Response, error) {
		response := compositeJSON(status, body)
		response.Request = r
		return response, nil
	}
	if r.URL.Host == "oauth2.googleapis.com" && r.Method == http.MethodPost && r.URL.Path == "/token" {
		return respond(200, `{"access_token":"fictional-access","token_type":"Bearer","expires_in":3600}`)
	}
	if r.Header.Get("Authorization") != "Bearer fictional-access" {
		return respond(401, compositeGoogleError(401, "missing credentials"))
	}
	e.mu.Lock()
	e.requests = append(e.requests, r.Clone(r.Context()))
	e.mu.Unlock()
	for _, route := range e.routes {
		if route.method != r.Method || !route.host.MatchString(r.URL.Host) {
			continue
		}
		match := route.path.FindStringSubmatch(r.URL.Path)
		if match == nil {
			continue
		}
		stdout, _, exit := readHelperResponseIn(e.config, route.argv(match, r))
		if exit != 0 {
			return respond(503, compositeGoogleError(503, "fixture provider failure"))
		}
		body, err := route.wrap([]byte(stdout))
		if err != nil {
			// Malformed fixture output reaches the client as malformed JSON.
			return respond(200, stdout)
		}
		return respond(200, compositeProject(body, r.URL.Query().Get("fields")))
	}
	e.mu.Lock()
	e.unhandled = append(e.unhandled, r.Method+" "+r.URL.Host+r.URL.Path+"?"+r.URL.RawQuery)
	e.mu.Unlock()
	return respond(501, compositeGoogleError(501, "gcloud emulation has no translation"))
}

func (e *gcloudEmulation) requireHandled(t *testing.T) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.unhandled) > 0 {
		t.Errorf("gcloud emulation received %d untranslated requests:\n%s", len(e.unhandled), strings.Join(e.unhandled, "\n"))
	}
}
