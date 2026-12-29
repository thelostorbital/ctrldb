// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Compute resources live in the storage-factory state exactly as the SDK
// fixture's inserts recorded them. These handlers expose the same objects
// through the Compute REST surface: get by name or numeric ID, filtered
// lists, aggregated lists and operations.
func registerCompositeComputeRoutes(f *compositeGoogleFake) {
	const prefix = `/compute/v1/projects/([a-z0-9-]+)`
	f.route(http.MethodGet, "compute.googleapis.com", prefix+`/(regions/[a-z0-9-]+)/routers/([A-Za-z0-9._-]+)/(getNatIpInfo|getRouterStatus)`, compositeRouterMethod)
	f.route(http.MethodGet, "compute.googleapis.com", prefix+`/(zones/[a-z0-9-]+)/instances/([A-Za-z0-9._-]+)/serialPort`, compositeSerialPort)
	f.route(http.MethodGet, "compute.googleapis.com", prefix+`/aggregated/([A-Za-z]+)`, compositeComputeAggregated)
	f.route(http.MethodGet, "compute.googleapis.com", prefix+`/(global)/([A-Za-z]+)`, compositeComputeList)
	f.route(http.MethodGet, "compute.googleapis.com", prefix+`/(regions/[a-z0-9-]+|zones/[a-z0-9-]+)/([A-Za-z]+)`, compositeComputeList)
	f.route(http.MethodGet, "compute.googleapis.com", prefix+`/(global)/([A-Za-z]+)/([A-Za-z0-9._-]+)`, compositeComputeGet)
	f.route(http.MethodGet, "compute.googleapis.com", prefix+`/(regions/[a-z0-9-]+|zones/[a-z0-9-]+)/([A-Za-z]+)/([A-Za-z0-9._-]+)`, compositeComputeGet)
}

// compositeComputeItems returns the recorded resources of one collection in
// one scope ("global", "regions/<r>" or "zones/<z>").
func compositeComputeItems(state *storageFactorySDKState, scope, collection string) []map[string]any {
	var items []map[string]any
	add := func(item map[string]any) {
		if item != nil {
			items = append(items, item)
		}
	}
	switch collection {
	case "networks":
		add(state.Network)
	case "routes":
		items = append(items, state.Routes...)
	case "firewalls":
		add(state.Firewall)
	case "subnetworks":
		add(state.Subnet)
		add(state.RestoreSubnet)
	case "routers":
		add(state.Router)
	case "addresses":
		add(state.Address)
	case "disks":
		names := make([]string, 0, len(state.Disks))
		for name := range state.Disks {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			add(state.Disks[name])
		}
	case "instances":
		add(state.Instance)
	case "operations":
		items = compositeOperations(state)
	}
	var scoped []map[string]any
	for _, item := range items {
		if compositeComputeScope(item) == scope {
			scoped = append(scoped, item)
		}
	}
	return scoped
}

// compositeComputeScope derives an item's scope from its selfLink.
func compositeComputeScope(item map[string]any) string {
	link, _ := item["selfLink"].(string)
	_, rest, ok := strings.Cut(link, "/projects/")
	if !ok {
		return ""
	}
	parts := strings.Split(rest, "/")
	if len(parts) >= 3 && parts[1] == "global" {
		return "global"
	}
	if len(parts) >= 4 && (parts[1] == "regions" || parts[1] == "zones") {
		return parts[1] + "/" + parts[2]
	}
	return ""
}

// compositeOperations reads every operation the SDK fixture published as a
// describe response, so native operation reads observe the same records.
func compositeOperations(state *storageFactorySDKState) []map[string]any {
	paths, _ := filepath.Glob(filepath.Join(state.SDK, "responses", "compute_operations_describe_*"))
	sort.Strings(paths)
	var ops []map[string]any
	for _, path := range paths {
		if strings.HasSuffix(path, ".exit") {
			continue
		}
		raw, err := os.ReadFile(path)
		var op map[string]any
		if err != nil || json.Unmarshal(raw, &op) != nil || op["kind"] != "compute#operation" {
			continue
		}
		ops = append(ops, op)
	}
	return ops
}

func compositeComputeList(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project {
		return 403, compositeGoogleError(403, "foreign project"), false
	}
	items, err := compositeFilter(compositeComputeItems(state, match[2], match[3]), r.URL.Query().Get("filter"))
	if err != nil {
		return 400, compositeGoogleError(400, err.Error()), false
	}
	if items == nil {
		items = []map[string]any{}
	}
	return 200, map[string]any{"items": items}, false
}

// compositeDescribeKeys names the SDK describe response for each collection.
var compositeDescribeKeys = map[string]string{
	"networks": "compute_networks_describe_", "subnetworks": "compute_networks_subnets_describe_",
	"routers": "compute_routers_describe_", "addresses": "compute_addresses_describe_",
	"firewalls": "compute_firewall-rules_describe_", "disks": "compute_disks_describe_",
	"instances": "compute_instances_describe_",
}

func compositeComputeGet(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project {
		return 403, compositeGoogleError(403, "foreign project"), false
	}
	// Operations are published by name, sometimes with a scenario-specific
	// projection; serve the one matching this request's field mask.
	if match[3] == "operations" {
		if fields := r.URL.Query().Get("fields"); fields != "" {
			key := "compute_operations_describe_" + match[4]
			if _, err := os.Stat(filepath.Join(state.SDK, "responses", key+"."+backupHash([]byte("--format=json("+fields+")")))); err == nil {
				raw, status := compositeScriptedFields(state, key, fields)
				if status != http.StatusOK {
					return status, compositeGoogleError(status, "operation unavailable"), false
				}
				return 200, raw, false
			}
		}
	}
	for _, item := range compositeComputeItems(state, match[2], match[3]) {
		if item["name"] == match[4] || fmt.Sprint(item["id"]) == match[4] {
			// A scenario may publish a substituted description (for example a
			// replaced resource); serve exactly what an SDK describe returns.
			if key, ok := compositeDescribeKeys[match[3]]; ok {
				if raw, status := compositeScriptedFields(state, key+fmt.Sprint(item["id"]), r.URL.Query().Get("fields")); status != http.StatusNotFound {
					if status != http.StatusOK {
						return status, compositeGoogleError(status, "resource unavailable"), false
					}
					return 200, raw, false
				}
			}
			return 200, item, false
		}
	}
	// Later firewalls (the application firewall) exist only as the SDK
	// fixture's published description.
	if match[3] == "firewalls" && match[2] == "global" {
		if raw, ok := compositeScripted(state, "compute_firewall-rules_describe_"+match[4]); ok {
			return 200, raw, false
		}
	}
	// Some SDK scenarios publish only the status projection of an operation.
	if match[3] == "operations" {
		raw, err := os.ReadFile(filepath.Join(state.SDK, "responses", "compute_operations_describe_"+match[4]))
		var op map[string]any
		if err == nil && json.Unmarshal(raw, &op) == nil && op["name"] == match[4] && op["kind"] == nil {
			return 200, op, false
		}
	}
	return 404, compositeGoogleError(404, "resource not found"), false
}

func compositeComputeAggregated(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project {
		return 403, compositeGoogleError(403, "foreign project"), false
	}
	scopes := map[string][]map[string]any{}
	for _, scope := range []string{"global", "regions/us-central1", "zones/us-central1-a"} {
		items, err := compositeFilter(compositeComputeItems(state, scope, match[2]), r.URL.Query().Get("filter"))
		if err != nil {
			return 400, compositeGoogleError(400, err.Error()), false
		}
		if len(items) > 0 {
			scopes[scope] = items
		}
	}
	out := map[string]any{}
	for scope, items := range scopes {
		out[scope] = map[string]any{match[2]: items}
	}
	return 200, map[string]any{"items": out}, false
}

var compositeFilterClause = regexp.MustCompile(`^\(?\s*([A-Za-z.]+)\s*(=|!=|eq|ne)\s*(.+?)\s*\)?$`)

// compositeFilter applies the Compute list filter forms CtrlDB sends: one or
// more clauses joined by AND, each `field = "value"`, `field != value`, or the
// regular-expression forms `field eq re` / `field ne re`.
func compositeFilter(items []map[string]any, filter string) ([]map[string]any, error) {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return items, nil
	}
	clauses := regexp.MustCompile(`\)\s+(?i:AND)\s+\(|\s+(?i:AND)\s+`).Split(filter, -1)
	type test func(map[string]any) bool
	var tests []test
	for _, clause := range clauses {
		m := compositeFilterClause.FindStringSubmatch(strings.TrimSpace(clause))
		if m == nil {
			return nil, fmt.Errorf("unsupported filter clause %q", clause)
		}
		field, op, value := m[1], m[2], strings.Trim(m[3], `"`)
		var re *regexp.Regexp
		if op == "eq" || op == "ne" {
			var err error
			if re, err = regexp.Compile("^(?:" + value + ")$"); err != nil {
				return nil, err
			}
		}
		tests = append(tests, func(item map[string]any) bool {
			got := compositeField(item, field)
			switch op {
			case "=":
				return got == value
			case "!=":
				return got != value
			case "eq":
				return re.MatchString(got)
			default:
				return !re.MatchString(got)
			}
		})
	}
	var out []map[string]any
	for _, item := range items {
		keep := true
		for _, t := range tests {
			keep = keep && t(item)
		}
		if keep {
			out = append(out, item)
		}
	}
	return out, nil
}

func compositeField(item map[string]any, field string) string {
	var value any = item
	for _, part := range strings.Split(field, ".") {
		m, ok := value.(map[string]any)
		if !ok {
			return ""
		}
		value = m[part]
	}
	if value == nil {
		return ""
	}
	if s, ok := value.(string); ok {
		return s
	}
	return fmt.Sprint(value)
}

// compositeRouterMethod serves router custom reads from the same responses
// the SDK fixture published for the created router.
func compositeRouterMethod(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project || state.Router == nil || (state.Router["name"] != match[3] && fmt.Sprint(state.Router["id"]) != match[3]) || compositeComputeScope(state.Router) != match[2] {
		return 404, compositeGoogleError(404, "router not found"), false
	}
	command := map[string]string{"getNatIpInfo": "get-nat-ip-info", "getRouterStatus": "get-status"}[match[4]]
	raw, err := os.ReadFile(filepath.Join(state.SDK, "responses", "compute_routers_"+command+"_"+fmt.Sprint(state.Router["id"])))
	if err != nil {
		return 404, compositeGoogleError(404, "router method result not recorded"), false
	}
	return 200, json.RawMessage(raw), false
}

// compositeSerialPort serves the first-boot serial output the SDK fixture
// published for the original VM.
func compositeSerialPort(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project || state.Instance == nil || compositeComputeScope(state.Instance) != match[2] || (state.Instance["name"] != match[3] && fmt.Sprint(state.Instance["id"]) != match[3]) || r.URL.Query().Get("port") != "4" {
		return 404, compositeGoogleError(404, "instance not found"), false
	}
	raw, ok := compositeScripted(state, "compute_instances_get-serial-port-output_"+fmt.Sprint(state.Instance["id"]))
	if !ok {
		return 404, compositeGoogleError(404, "serial output not available"), false
	}
	return 200, raw, false
}
