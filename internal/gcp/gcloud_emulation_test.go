// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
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
	// projectNumber is the number in the last emulated project read; the
	// legacy lock-object permission target carried it.
	projectNumber string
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
	// The emulated Troubleshooter has no quota. The shared pacer would carry
	// grants across tests in this binary and queue past per-call test limits;
	// its own behaviour is covered by the quota tests. Emulated tests are never
	// parallel (t.Setenv above), so the swap is not shared with a running test.
	saved := sharedTroubleshooterPacer
	sharedTroubleshooterPacer = &troubleshooterPacer{window: troubleshooterWindow, limit: 1 << 20}
	t.Cleanup(func() { sharedTroubleshooterPacer = saved })
	return e
}

func (e *gcloudEmulation) route(method, host, path string, argv func([]string, *http.Request) []string, wrap func([]byte) (any, error)) {
	e.routes = append(e.routes, gcloudEmulationRoute{method: method, host: regexp.MustCompile("^" + strings.ReplaceAll(host, ".", `\.`) + "$"), path: regexp.MustCompile("^" + path + "$"), argv: argv, wrap: wrap})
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
		if items == nil {
			// gcloud printing null is not an empty list; pass it on malformed.
			return nil, errors.New("null list output")
		}
		if len(items) == 0 {
			return map[string]any{}, nil
		}
		return map[string]any{field: items}, nil
	}
}

// aggregatedArgv records an aggregated list's per-item field mask
// (items/*(<collection>(fields),...)) as the gcloud projection the legacy list
// command carried.
func aggregatedArgv(collection string, args []string) func([]string, *http.Request) []string {
	pattern := regexp.MustCompile(`items/\*\(` + collection + `\(([^()]*(?:\([^()]*\)[^()]*)*)\)`)
	return func(_ []string, r *http.Request) []string {
		out := append([]string(nil), args...)
		if m := pattern.FindStringSubmatch(r.URL.Query().Get("fields")); m != nil {
			out = append(out, "--format=json("+m[1]+")")
		}
		return out
	}
}

// emulatedStatus lets a wrapper answer with a non-200 API status.
type emulatedStatus struct {
	code int
	body any
}

// gcloudObjectRows accepts an object, or the legacy object read's row array
// (storage objects list <object>): no rows is absence, one row is the object.
func gcloudObjectRows(output []byte) (any, error) {
	if trimmed := bytes.TrimSpace(output); len(trimmed) > 0 && trimmed[0] == '[' {
		var rows []json.RawMessage
		if err := json.Unmarshal(trimmed, &rows); err != nil || len(rows) > 1 {
			return nil, errors.New("ambiguous object rows")
		}
		status, body := lockMetadata(string(trimmed))
		return emulatedStatus{status, body}, nil
	}
	return gcloudObject(output)
}

// gcloudAggregated groups a gcloud list into an aggregatedList response keyed
// by each item's region or zone scope.
func gcloudAggregated(collection string) func([]byte) (any, error) {
	return func(output []byte) (any, error) {
		var items []map[string]any
		if err := json.Unmarshal(output, &items); err != nil {
			return nil, err
		}
		if items == nil {
			return nil, errors.New("null list output")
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

var objectMediaPath = regexp.MustCompile(`^/storage/v1/b/([a-z0-9._-]+)/o/(.+)$`)

var projectInPath = regexp.MustCompile(`/projects/([a-z][a-z0-9-]{4,28}[a-z0-9])(/|:|$)`)

// lockFixtureProvider is the provider behaviour a lock-observation fixture
// scripted for the legacy programs: the lock object's metadata before and
// after its pinned read (SDK record rows), a denied read, identity drift and
// the deletion guard. The emulation serves the same behaviour.
type lockFixtureProvider struct {
	bucket, object string
	before, after  string
	denied         bool
	mode           string
	guard          json.RawMessage
	// metadataFile, when set, holds the current SDK record rows that the
	// fixture's write program updates; reads follow it instead of before/after.
	metadataFile string
	// guardMarker, when it exists, switches the served guard to changedGuard
	// (a provider that changes the guard after accepting an upload).
	guardMarker  string
	changedGuard json.RawMessage

	mu            sync.Mutex
	metadataReads int
	projectReads  int
	guardReads    int
}

var lockFixtures sync.Map

func registerLockFixture(t *testing.T, config string, p *lockFixtureProvider) {
	t.Helper()
	lockFixtures.Store(config, p)
	t.Cleanup(func() { lockFixtures.Delete(config) })
}

func (e *gcloudEmulation) lockFixture() *lockFixtureProvider {
	value, _ := lockFixtures.Load(e.config)
	p, _ := value.(*lockFixtureProvider)
	return p
}

// lockMetadata converts one SDK record row array to a JSON API object, or
// reports absence for an empty array.
func lockMetadata(rows string) (int, any) {
	var parsed []map[string]any
	if json.Unmarshal([]byte(rows), &parsed) != nil {
		return 200, rows
	}
	if len(parsed) == 0 {
		return 404, compositeGoogleError(404, "object not found")
	}
	object := parsed[0]
	if crc, ok := object["crc32c_hash"]; ok {
		object["crc32c"] = crc
		delete(object, "crc32c_hash")
	}
	if created, ok := object["timeCreated"].(string); ok && strings.HasSuffix(created, "+00:00") {
		object["timeCreated"] = strings.TrimSuffix(created, "+00:00") + "Z"
	}
	return 200, object
}

// projectIAMDecisions holds, per SDK config, the project-level decisions a
// test scripted for the legacy project IAM program, keyed by permission.
var projectIAMDecisions sync.Map

func registerProjectIAMDecisions(t *testing.T, config string, decisions map[string]string) {
	t.Helper()
	projectIAMDecisions.Store(config, decisions)
	t.Cleanup(func() { projectIAMDecisions.Delete(config) })
}

// projectDecision converts a canonical project IAM decision to the
// Troubleshooter response for the requested tuple.
func projectDecision(raw string, principal, resource string) any {
	var d struct {
		Tuple                          map[string]string `json:"accessTuple"`
		Overall, Allow, Deny, Boundary string
	}
	if json.Unmarshal([]byte(raw), &d) != nil {
		return raw
	}
	tuple := map[string]string{}
	for k, v := range d.Tuple {
		tuple[k] = v
	}
	tuple["principal"], tuple["fullResourceName"] = principal, resource
	return map[string]any{"accessTuple": tuple, "overallAccessState": d.Overall,
		"allowPolicyExplanation": map[string]string{"allowAccessState": d.Allow},
		"denyPolicyExplanation":  map[string]string{"denyAccessState": d.Deny},
		"pabPolicyExplanation":   map[string]string{"principalAccessBoundaryAccessState": d.Boundary}}
}

// writerExplanations holds, per SDK config, the detailed deny explanations a
// test scripted for the legacy writer no-deny program, keyed by probe.
var writerExplanations sync.Map

type writerExplanation struct {
	status int
	body   any
}

func registerWriterExplanations(t *testing.T, config string, explanations map[IAMProbe]writerExplanation) {
	t.Helper()
	writerExplanations.Store(config, explanations)
	t.Cleanup(func() { writerExplanations.Delete(config) })
}

// selectContextDecision returns the program's decision for one tuple. Programs
// answer either one decision or several named ones (for example a subnet's
// create and parent checks); a multi-decision answer is matched by permission
// and condition resource.
func selectContextDecision(out []byte, permission, resource string) ([]byte, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(out, &fields) != nil {
		return out, true
	}
	if _, single := fields["decision"]; single {
		return out, true
	}
	for _, raw := range fields {
		var wire struct {
			Decision struct {
				Tuple struct {
					Permission string `json:"permission"`
				} `json:"accessTuple"`
			} `json:"decision"`
			Context struct {
				Resource struct {
					Name string `json:"name"`
				} `json:"resource"`
			} `json:"conditionContext"`
		}
		if json.Unmarshal(raw, &wire) == nil && wire.Decision.Tuple.Permission == permission && wire.Context.Resource.Name == resource {
			return raw, true
		}
	}
	return nil, false
}

// contextDecisionResponse converts a legacy contextual decision (decision plus
// conditionContext) to the Troubleshooter response for the same tuple.
func contextDecisionResponse(response string) any {
	var recorded map[string]json.RawMessage
	if json.Unmarshal([]byte(response), &recorded) != nil {
		return response
	}
	var decision map[string]json.RawMessage
	_ = json.Unmarshal(recorded["decision"], &decision)
	var accessTuple map[string]any
	_ = json.Unmarshal(decision["accessTuple"], &accessTuple)
	if accessTuple != nil && recorded["conditionContext"] != nil {
		accessTuple["conditionContext"] = recorded["conditionContext"]
	}
	out := map[string]any{"accessTuple": accessTuple}
	for field, wrap := range map[string][2]string{"overall": {"overallAccessState", ""}, "allow": {"allowPolicyExplanation", "allowAccessState"}, "deny": {"denyPolicyExplanation", "denyAccessState"}, "boundary": {"pabPolicyExplanation", "principalAccessBoundaryAccessState"}} {
		value, ok := decision[field]
		if !ok {
			continue
		}
		if wrap[1] == "" {
			out[wrap[0]] = value
		} else {
			out[wrap[0]] = map[string]json.RawMessage{wrap[1]: value}
		}
	}
	return out
}

// recordMetadata answers an object metadata read from the fixture's legacy
// record-read program (mode get), which reflects the fixture's own writes. ok
// is false when no program is installed or it does not recognise the call
// (exit 9); the scripted describe responses then apply.
func (e *gcloudEmulation) recordMetadata(r *http.Request, bucket, object string) (int, any, bool) {
	name, err := url.PathUnescape(object)
	if err != nil {
		return 0, nil, false
	}
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	target, _ := json.Marshal(sdkRecordReadTarget{Account: account, Project: r.Header.Get("X-Goog-User-Project"), Bucket: bucket, Object: name, Mode: "get"})
	out, ok, err := e.runFixtureProgram(r, sdkRecordReadProgram, target)
	if !ok || fixtureExitCode(err) == 9 {
		return 0, nil, false
	}
	if log, logErr := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); logErr == nil {
		_, _ = log.WriteString("storage objects describe gs://" + bucket + "/" + name + " --account=" + account + "\n")
		_ = log.Close()
	}
	if err != nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	status, body := lockMetadata(string(out))
	return status, compositeProject(body, r.URL.Query().Get("fields")), true
}

// serviceUsage serves Service Usage batch get, batch enable and operation
// reads from the fixture's legacy programs on the same state, converting the
// legacy ServiceUsageV1 record to the API shapes. ok is false for other paths.
func (e *gcloudEmulation) serviceUsage(r *http.Request) (int, any, bool) {
	if r.URL.Host != "serviceusage.googleapis.com" {
		return 0, nil, false
	}
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	project := r.Header.Get("X-Goog-User-Project")
	log := func(line string) {
		if f, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.WriteString(line + " --account=" + account + " --project=" + project + "\n")
			_ = f.Close()
		}
	}
	path := r.URL.EscapedPath()
	// The real API returns every service's full configuration unless the
	// request names its fields (2.8 MB in live attempt 102).
	fields := r.URL.Query().Get("fields")
	var number string
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/services:batchEnable") && fields != string(serviceOperationProjection),
		r.Method == http.MethodGet && strings.HasSuffix(path, "/services:batchGet") && fields != string(serviceStatesProjection),
		r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/operations/") && fields != string(serviceOperationProjection):
		return 400, compositeGoogleError(400, "service usage request without its field projection"), true
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/services:batchEnable") && strings.HasPrefix(path, "/v1/projects/"):
		number = strings.TrimSuffix(strings.TrimPrefix(path, "/v1/projects/"), "/services:batchEnable")
		var body struct {
			ServiceIDs []string `json:"serviceIds"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			return 400, compositeGoogleError(400, "invalid batch enable"), true
		}
		// The API request has no request ID; the legacy closed target did.
		target, _ := json.Marshal(serviceUsageEnableTarget{Account: account, Project: project, ProjectNumber: number, RequestID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", Services: body.ServiceIDs})
		log("services enable " + strings.Join(body.ServiceIDs, " "))
		out, ok, err := e.runFixtureProgram(r, serviceUsageEnableProgram, target)
		if !ok || err != nil {
			return 503, compositeGoogleError(503, "fixture provider failure"), true
		}
		return 200, json.RawMessage(out), true
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/services:batchGet") && strings.HasPrefix(path, "/v1/projects/"):
		number = strings.TrimSuffix(strings.TrimPrefix(path, "/v1/projects/"), "/services:batchGet")
		var services []string
		for _, name := range r.URL.Query()["names"] {
			services = append(services, name[strings.LastIndex(name, "/")+1:])
		}
		slices.Sort(services)
		target, _ := json.Marshal(serviceUsageReadTarget{Account: account, Project: project, ProjectNumber: number, Services: services})
		log("services batch-get " + strings.Join(services, " "))
		out, ok, err := e.runFixtureProgram(r, sdkServiceUsageReadProgram, target)
		var reply struct {
			States map[string]string `json:"states"`
		}
		if !ok || err != nil || json.Unmarshal(out, &reply) != nil {
			return 503, compositeGoogleError(503, "fixture provider failure"), true
		}
		items := []map[string]string{}
		for _, service := range services {
			items = append(items, map[string]string{"name": "projects/" + number + "/services/" + service, "state": reply.States[service]})
		}
		return 200, map[string]any{"services": items}, true
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/operations/"):
		operation := strings.TrimPrefix(path, "/v1/")
		target, _ := json.Marshal(serviceUsageReadTarget{Account: account, Project: project, ProjectNumber: "0", Operation: operation})
		// The operation read carries no project number in its path; the
		// legacy target's number comes from the identity this test scripted.
		if raw, _, code := readHelperResponseLogged(e.config, []string{"projects", "describe", project}, false); code == 0 {
			var p struct {
				ProjectNumber string `json:"projectNumber"`
			}
			if json.Unmarshal([]byte(raw), &p) == nil && p.ProjectNumber != "" {
				target, _ = json.Marshal(serviceUsageReadTarget{Account: account, Project: project, ProjectNumber: p.ProjectNumber, Operation: operation})
			}
		}
		log("services operations describe " + operation)
		out, ok, err := e.runFixtureProgram(r, sdkServiceUsageReadProgram, target)
		var reply struct {
			Done   bool `json:"done"`
			Failed bool `json:"failed"`
		}
		if !ok || err != nil || json.Unmarshal(out, &reply) != nil {
			return 503, compositeGoogleError(503, "fixture provider failure"), true
		}
		op := map[string]any{"name": operation, "done": reply.Done}
		if reply.Failed {
			op["error"] = map[string]any{"code": 9, "message": "fixture operation failed"}
		}
		return 200, op, true
	}
	return 0, nil, false
}

var subnetInsertPath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/regions/([a-z0-9-]+)/subnetworks$`)

// subnetInsertNamed serves a subnet insert from the fixture's legacy program,
// rebuilding the closed target: numeric parent ID from the request's network
// link, the reviewed parent name link restored (when known) and the body in
// its canonical reviewed form. ok is false for other requests.
func (e *gcloudEmulation) subnetInsertNamed(r *http.Request, networkName string) (int, any, bool) {
	m := subnetInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "compute.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body provisionedSubnetBody
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid subnet"), true
	}
	networkID := body.Network[strings.LastIndex(body.Network, "/")+1:]
	if networkName != "" {
		body.Network = "projects/" + m[1] + "/global/networks/" + networkName
	}
	canonical, _ := json.Marshal(body)
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	target, _ := json.Marshal(sdkSubnetInsertTarget{Account: account, Project: m[1], Region: m[2], RequestID: r.URL.Query().Get("requestId"), NetworkID: networkID, Body: canonical})
	if f, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString("compute networks subnets create " + body.Name + " --region=" + m[2] + " --account=" + account + " --project=" + m[1] + "\n")
		_ = f.Close()
	}
	out, ok, err := e.runFixtureProgram(r, subnetInsertProgram, target)
	if !ok || err != nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	return 200, json.RawMessage(out), true
}

var (
	routerInsertPath  = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/regions/([a-z0-9-]+)/routers$`)
	addressInsertPath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/regions/([a-z0-9-]+)/addresses$`)
)

// emulationAccount is the fixture's selected account.
func (e *gcloudEmulation) emulationAccount() string {
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			return rows[0].Account
		}
	}
	return ""
}

// runInsertProgram logs and runs one legacy insert program for an emulated
// insert; a failed program is an unknown outcome (503).
func (e *gcloudEmulation) runInsertProgram(r *http.Request, program string, target []byte, line string) (int, any, bool) {
	if f, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString(line + "\n")
		_ = f.Close()
	}
	out, ok, err := e.runFixtureProgram(r, program, target)
	if !ok || err != nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	return 200, json.RawMessage(out), true
}

// routerInsertNamed rebuilds the closed router target: numeric network and
// NAT subnet IDs from the request links, their reviewed name links restored
// from names (numeric ID to resource name), body in canonical reviewed form.
func (e *gcloudEmulation) routerInsertNamed(r *http.Request, names map[string]string) (int, any, bool) {
	m := routerInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "compute.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body provisionedRouterBody
	if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.NATs) != 1 {
		return 400, compositeGoogleError(400, "invalid router"), true
	}
	networkID := body.Network[strings.LastIndex(body.Network, "/")+1:]
	if name := names[networkID]; name != "" {
		body.Network = "projects/" + m[1] + "/global/networks/" + name
	}
	var subnetIDs []string
	for i, subnet := range body.NATs[0].Subnets {
		id := subnet.Name[strings.LastIndex(subnet.Name, "/")+1:]
		subnetIDs = append(subnetIDs, id)
		if name := names[id]; name != "" {
			body.NATs[0].Subnets[i].Name = "projects/" + m[1] + "/regions/" + m[2] + "/subnetworks/" + name
		}
	}
	canonical, _ := json.Marshal(body)
	account := e.emulationAccount()
	target, _ := json.Marshal(sdkRouterInsertTarget{Account: account, Project: m[1], Region: m[2], RequestID: r.URL.Query().Get("requestId"), NetworkID: networkID, SubnetIDs: subnetIDs, Body: canonical})
	return e.runInsertProgram(r, routerInsertProgram, target, "compute routers create "+body.Name+" --region="+m[2]+" --account="+account+" --project="+m[1])
}

// addressInsertNamed rebuilds the closed address target the same way.
func (e *gcloudEmulation) addressInsertNamed(r *http.Request, names map[string]string) (int, any, bool) {
	m := addressInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "compute.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body provisionedAddressBody
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid address"), true
	}
	subnetID := body.Subnetwork[strings.LastIndex(body.Subnetwork, "/")+1:]
	if name := names[subnetID]; name != "" {
		body.Subnetwork = "projects/" + m[1] + "/regions/" + m[2] + "/subnetworks/" + name
	}
	canonical, _ := json.Marshal(body)
	account := e.emulationAccount()
	target, _ := json.Marshal(sdkAddressInsertTarget{Account: account, Project: m[1], Region: m[2], RequestID: r.URL.Query().Get("requestId"), SubnetID: subnetID, Body: canonical})
	return e.runInsertProgram(r, addressInsertProgram, target, "compute addresses create "+body.Name+" --region="+m[2]+" --account="+account+" --project="+m[1])
}

var diskInsertPath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/zones/([a-z0-9-]+)/disks$`)

// diskInsert serves a disk insert from the fixture's legacy program with the
// body in its canonical reviewed form. ok is false for other requests.
func (e *gcloudEmulation) diskInsert(r *http.Request) (int, any, bool) {
	m := diskInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "compute.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body provisionedDiskBody
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid disk"), true
	}
	canonical, _ := json.Marshal(body)
	account := e.emulationAccount()
	target, _ := json.Marshal(sdkDiskInsertTarget{Account: account, Project: m[1], Zone: m[2], RequestID: r.URL.Query().Get("requestId"), Body: canonical})
	return e.runInsertProgram(r, diskInsertProgram, target, "compute disks create "+body.Name+" --zone="+m[2]+" --account="+account+" --project="+m[1])
}

var networkInsertPath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/global/networks$`)

// networkInsert serves a network insert from the fixture's legacy insert
// program, rebuilding the closed target with the body in its reviewed
// canonical form. ok is false for other requests.
func (e *gcloudEmulation) networkInsert(r *http.Request) (int, any, bool) {
	m := networkInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "compute.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body provisionedNetworkBody
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid network"), true
	}
	canonical, _ := json.Marshal(body)
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	target, _ := json.Marshal(sdkNetworkInsertTarget{Account: account, Project: m[1], RequestID: r.URL.Query().Get("requestId"), Body: canonical})
	if f, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString("compute networks create " + body.Name + " --account=" + account + " --project=" + m[1] + "\n")
		_ = f.Close()
	}
	out, ok, err := e.runFixtureProgram(r, networkInsertProgram, target)
	if !ok || err != nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	return 200, json.RawMessage(out), true
}

var firewallInsertPath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/global/firewalls$`)

// firewallInsert serves a firewall insert from the fixture's legacy insert
// program with the closed target it took: the numeric network ID comes from
// the body's network link (which the legacy program set itself) and the rest
// of the body is passed through. ok is false for other requests.
func (e *gcloudEmulation) firewallInsert(r *http.Request) (int, any, bool) {
	return e.firewallInsertNamed(r, "")
}

// firewallInsertNamed rebuilds the closed legacy body: the network link the
// legacy program replaced with the numeric ID is restored to the network name
// path (when the caller knows the name), and the body is re-encoded in the
// canonical form of its reviewed type, which the closed targets require.
func (e *gcloudEmulation) firewallInsertNamed(r *http.Request, networkName string) (int, any, bool) {
	m := firewallInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "compute.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body map[string]json.RawMessage
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid firewall"), true
	}
	var network string
	_ = json.Unmarshal(body["network"], &network)
	networkID := network[strings.LastIndex(network, "/")+1:]
	if networkName != "" {
		body["network"], _ = json.Marshal("projects/" + m[1] + "/global/networks/" + networkName)
	}
	rest, _ := json.Marshal(body)
	var canonical any = &provisionedFirewallBody{}
	if _, application := body["sourceServiceAccounts"]; application {
		canonical = &applicationFirewallBody{}
	}
	if json.Unmarshal(rest, canonical) == nil {
		rest, _ = json.Marshal(canonical)
	}
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	target, _ := json.Marshal(sdkFirewallInsertTarget{Account: account, Project: m[1], RequestID: r.URL.Query().Get("requestId"), NetworkID: networkID, Body: rest})
	if f, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString("compute firewall-rules create --network=" + networkID + " --account=" + account + " --project=" + m[1] + "\n")
		_ = f.Close()
	}
	out, ok, err := e.runFixtureProgram(r, firewallInsertProgram, target)
	if !ok || err != nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	return 200, json.RawMessage(out), true
}

var (
	networkDeletePath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/global/networks/([0-9]+)$`)
	subnetDeletePath  = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/regions/([a-z0-9-]+)/subnetworks/([0-9]+)$`)
)

// numericDelete serves a numeric-ID network or subnet delete from the
// fixture's legacy delete program with the closed-target fields the API
// request carries (the subnet name is not part of the request). A failed
// program is an unknown outcome (503). ok is false for other paths.
func (e *gcloudEmulation) numericDelete(r *http.Request) (int, any, bool) {
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	requestID := r.URL.Query().Get("requestId")
	var program string
	var target []byte
	var line string
	if m := networkDeletePath.FindStringSubmatch(r.URL.EscapedPath()); m != nil {
		program = networkDeleteIDProgram
		target, _ = json.Marshal(sdkNetworkDeleteIDTarget{Account: account, Project: m[1], NetworkID: m[2], RequestID: requestID})
		line = "compute networks delete " + m[2] + " --project=" + m[1]
	} else if m := subnetDeletePath.FindStringSubmatch(r.URL.EscapedPath()); m != nil {
		program = subnetDeleteIDProgram
		target, _ = json.Marshal(sdkSubnetDeleteIDTarget{Account: account, Project: m[1], Region: m[2], SubnetID: m[3], RequestID: requestID})
		line = "compute networks subnets delete " + m[3] + " --region=" + m[2] + " --project=" + m[1]
	} else {
		return 0, nil, false
	}
	if f, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString(line + " --account=" + account + "\n")
		_ = f.Close()
	}
	out, ok, err := e.runFixtureProgram(r, program, target)
	if !ok || err != nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	return 200, json.RawMessage(out), true
}

var diskResizePath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/zones/([a-z0-9-]+)/disks/([0-9]+)/resize$`)

// diskResize serves a numeric-ID disk resize from the fixture's legacy resize
// program with the closed target fields the API request carries (the disk
// name and old size are not part of the API request and stay empty). A failed
// program is an unknown outcome (503).
func (e *gcloudEmulation) diskResize(r *http.Request, project, zone, disk string) (int, any) {
	var body struct {
		SizeGb string `json:"sizeGb"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid resize")
	}
	size, err := strconv.ParseInt(body.SizeGb, 10, 64)
	if err != nil {
		return 400, compositeGoogleError(400, "invalid size")
	}
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	target, _ := json.Marshal(sdkDiskResizeTarget{Account: account, Project: project, Zone: zone, DiskID: disk, RequestID: r.URL.Query().Get("requestId"), NewSizeGiB: size})
	// The live API answers at once; the resize then runs for the time a real
	// operation takes, which later compute reads wait out.
	defer liveOperationStarted(time.Duration(liveResizeNanos.Load()))
	if f, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString("compute disks resize " + disk + " --zone=" + zone + " --size=" + body.SizeGb + " --account=" + account + " --project=" + project + "\n")
		_ = f.Close()
	}
	out, ok, err := e.runFixtureProgram(r, diskResizeProgram, target)
	if !ok || err != nil {
		return 503, compositeGoogleError(503, "fixture provider failure")
	}
	return 200, json.RawMessage(out)
}

// objectUpload serves a multipart object insert from the fixture's legacy
// upload program, called with the closed target the legacy transport built
// (account, project, bucket, object, expectedGeneration, content, crc32c), so
// fixture state, counters and ambiguous-write faults keep their meaning. A
// failed program is an unknown outcome (503).
func (e *gcloudEmulation) objectUpload(r *http.Request) (int, any) {
	bucket := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/upload/storage/v1/b/"), "/o")
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/related" || r.URL.Query().Get("uploadType") != "multipart" {
		return 400, compositeGoogleError(400, "unsupported upload")
	}
	reader := multipart.NewReader(r.Body, params["boundary"])
	var metadata struct {
		Name        string `json:"name"`
		ContentType string `json:"contentType"`
		CRC32C      string `json:"crc32c"`
	}
	var content []byte
	for i := 0; i < 2; i++ {
		part, err := reader.NextPart()
		if err != nil {
			return 400, compositeGoogleError(400, "incomplete upload")
		}
		raw, err := io.ReadAll(part)
		if err != nil {
			return 400, compositeGoogleError(400, "incomplete upload")
		}
		if i == 0 && json.Unmarshal(raw, &metadata) != nil {
			return 400, compositeGoogleError(400, "invalid metadata")
		}
		if i == 1 {
			content = raw
		}
	}
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	expected, err := strconv.ParseUint(r.URL.Query().Get("ifGenerationMatch"), 10, 64)
	if err != nil {
		return 400, compositeGoogleError(400, "missing precondition")
	}
	target, _ := json.Marshal(struct {
		Account            string `json:"account"`
		Project            string `json:"project"`
		Bucket             string `json:"bucket"`
		Object             string `json:"object"`
		ExpectedGeneration uint64 `json:"expectedGeneration"`
		Content            []byte `json:"content"`
		CRC32C             string `json:"crc32c"`
	}{account, r.Header.Get("X-Goog-User-Project"), bucket, metadata.Name, expected, content, metadata.CRC32C})
	if log, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = log.WriteString("storage objects insert gs://" + bucket + "/" + metadata.Name + " --if-generation-match=" + strconv.FormatUint(expected, 10) + "\n")
		_ = log.Close()
	}
	out, ok, err := e.runFixtureProgram(r, deploymentLockInsertProgram, target)
	if os.Getenv("CTRLDB_EMULATION_LOG") != "" {
		e.t.Logf("gcloud emulation: upload %s/%s gen=%d -> err=%v out=%.200s", bucket, metadata.Name, expected, err, out)
	}
	if !ok || err != nil {
		// Always logged: a failed upload is otherwise only "http 503" to the
		// code under test (live-timings preparation d612029b).
		e.t.Logf("gcloud emulation: upload %s/%s gen=%d failed: ok=%v exit=%d err=%v", bucket, metadata.Name, expected, ok, fixtureExitCode(err), err)
		return 503, compositeGoogleError(503, "fixture provider failure")
	}
	return 200, json.RawMessage(out)
}

var billingSKUPath = regexp.MustCompile(`^/v1/services/([A-Z0-9-]+)/skus$`)

// runFixtureProgram runs the fixture interpreter named by the config's gcloud
// info with the legacy program arguments. ok is false when no interpreter is
// configured; a non-zero exit or any stderr is a provider failure.
func (e *gcloudEmulation) runFixtureProgram(r *http.Request, program string, target []byte) ([]byte, bool, error) {
	raw, err := os.ReadFile(filepath.Join(e.config, "responses", "info"))
	var info struct {
		Basic struct {
			PythonLocation string `json:"python_location"`
		} `json:"basic"`
		Installation struct {
			SDKRoot string `json:"sdk_root"`
		} `json:"installation"`
	}
	if err != nil || json.Unmarshal(raw, &info) != nil || info.Basic.PythonLocation == "" {
		return nil, false, nil
	}
	// The fixture interpreter runs through the package's process boundary.
	started := time.Now()
	defer func() { liveFixtureTime(time.Since(started)) }()
	result, err := runPinnedProcess(r.Context(), runner.Request{
		Arguments: []string{"-I", "-S", "-c", program, info.Installation.SDKRoot, string(target)},
		Timeout:   time.Minute, StdoutLimitBytes: 16 << 20, StderrLimitBytes: 64 << 10,
	}, info.Basic.PythonLocation, []string{"CLOUDSDK_CONFIG=" + e.config, "PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8"})
	if err == nil && result.Stderr.String() != "" {
		err = errors.New("fixture program wrote to stderr")
	}
	return result.Stdout, true, err
}

// fixtureExitCode is the exit status of a fixture program that ran and
// failed, or -1.
func fixtureExitCode(err error) int {
	var failure *processFailure
	if errors.As(err, &failure) && failure.kind == processFailureExit {
		return failure.exitCode
	}
	return -1
}

// pricingPage serves one Cloud Billing SKU page from the fixture's catalog
// program, called exactly as the legacy reader called it (closed target with
// account, project, service and page token), so fixture pages, counters and
// faults keep their meaning. A failed or hung program is a provider failure.
func (e *gcloudEmulation) pricingPage(r *http.Request, service string) (int, any) {
	account := ""
	if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
		var rows []struct{ Account string }
		if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
			account = rows[0].Account
		}
	}
	target, err := json.Marshal(sdkPricingCatalogTarget{Account: account, Project: r.Header.Get("X-Goog-User-Project"), Service: "services/" + service, PageToken: r.URL.Query().Get("pageToken")})
	out, ok, runErr := e.runFixtureProgram(r, sdkPricingCatalogProgram, target)
	if os.Getenv("CTRLDB_EMULATION_LOG") != "" {
		e.t.Logf("gcloud emulation: pricing %s token=%q -> err=%v out=%.200s", service, r.URL.Query().Get("pageToken"), runErr, out)
	}
	if err != nil || !ok || runErr != nil {
		return 503, compositeGoogleError(503, "fixture provider failure")
	}
	return 200, json.RawMessage(out)
}

// replicationDecisions holds, per SDK config, the ordered decisions a test
// scripted for the legacy replication permission program, one per call.
var replicationDecisions sync.Map

type replicationDecisionSequence struct {
	mu        sync.Mutex
	responses map[string][]string
	calls     map[string]int
}

func replicationDecisionKey(principal, permission, resource string) string {
	return principal + "\x00" + permission + "\x00" + resource
}

// registerReplicationDecisions serves the replication fixture's sequences
// (keyed by the legacy program's JSON target) from the emulated Troubleshooter.
func registerReplicationDecisions(t *testing.T, config string, responses map[string][]string) {
	t.Helper()
	seq := &replicationDecisionSequence{responses: map[string][]string{}, calls: map[string]int{}}
	for raw, values := range responses {
		var target sdkReplicationIAMTarget
		if json.Unmarshal([]byte(raw), &target) != nil {
			t.Fatal("replication fixture target")
		}
		seq.responses[replicationDecisionKey(target.Principal, target.Permission, target.Resource)] = values
	}
	replicationDecisions.Store(config, seq)
	t.Cleanup(func() { replicationDecisions.Delete(config) })
}

// next returns the recorded decision for this call, as the legacy program's
// per-target counter did; a call beyond the script is a provider failure.
func (s *replicationDecisionSequence) next(principal, permission, resource string) (string, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := replicationDecisionKey(principal, permission, resource)
	values, ok := s.responses[key]
	if !ok {
		return "", false, false
	}
	n := s.calls[key]
	s.calls[key] = n + 1
	if n >= len(values) {
		return "", true, false
	}
	return values[n], true, true
}

// recordedDecision converts a canonical decision to the Troubleshooter
// response, keeping the recorded tuple so tuple faults reach the reader.
func recordedDecision(raw string) any {
	var d struct {
		Tuple                          map[string]string `json:"accessTuple"`
		Overall, Allow, Deny, Boundary string
	}
	if json.Unmarshal([]byte(raw), &d) != nil {
		return raw
	}
	out := map[string]any{"accessTuple": d.Tuple, "overallAccessState": d.Overall,
		"allowPolicyExplanation": map[string]string{"allowAccessState": d.Allow},
		"denyPolicyExplanation":  map[string]string{"denyAccessState": d.Deny}}
	if d.Boundary != "" {
		out["pabPolicyExplanation"] = map[string]string{"principalAccessBoundaryAccessState": d.Boundary}
	}
	return out
}

// iamContextRows holds, per SDK config, the contextual IAM decisions a test
// scripted for the legacy program; the emulated Troubleshooter serves them.
var iamContextRows sync.Map

func registerIAMContextRows(t *testing.T, config string, rows []backupAccessSDKFixture) {
	t.Helper()
	iamContextRows.Store(config, append([]backupAccessSDKFixture(nil), rows...))
	t.Cleanup(func() { iamContextRows.Delete(config) })
}

// troubleshoot answers one access tuple from the registered decision with the
// same principal, resource, permission and condition resource.
func (e *gcloudEmulation) troubleshoot(r *http.Request) (int, any) {
	raw, err := io.ReadAll(r.Body)
	var input struct {
		AccessTuple struct {
			Principal        string `json:"principal"`
			FullResourceName string `json:"fullResourceName"`
			Permission       string `json:"permission"`
			ConditionContext *struct {
				Resource struct{ Name, Service, Type string } `json:"resource"`
			} `json:"conditionContext,omitempty"`
		} `json:"accessTuple"`
	}
	if err != nil || json.Unmarshal(raw, &input) != nil {
		return 400, compositeGoogleError(400, "invalid troubleshoot request")
	}
	tuple := input.AccessTuple
	if value, ok := writerExplanations.Load(e.config); ok && tuple.ConditionContext != nil && r.URL.Query().Get("fields") == googleBackupDenyAccessProjection {
		for probe, explanation := range value.(map[IAMProbe]writerExplanation) {
			c := tuple.ConditionContext.Resource
			if probe.Principal != tuple.Principal || probe.FullResourceName != tuple.FullResourceName || probe.Permission != tuple.Permission || probe.ResourceName != c.Name || probe.ResourceService != c.Service || probe.ResourceType != c.Type {
				continue
			}
			// The legacy writer program shared the context interpreter's log.
			if log, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				_, _ = log.WriteString("sdk-context\n")
				_ = log.Close()
			}
			if explanation.status != 200 {
				return explanation.status, compositeGoogleError(explanation.status, "fixture provider failure")
			}
			return 200, explanation.body
		}
	}
	if value, ok := replicationDecisions.Load(e.config); ok && tuple.ConditionContext == nil {
		if raw, known, ok := value.(*replicationDecisionSequence).next(tuple.Principal, tuple.Permission, tuple.FullResourceName); known {
			// The legacy interpreter logs each program call.
			if log, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				_, _ = log.WriteString("sdk-replication-iam\n")
				_ = log.Close()
			}
			if !ok {
				return 503, compositeGoogleError(503, "fixture provider failure")
			}
			return 200, recordedDecision(raw)
		}
	}
	if tuple.ConditionContext == nil {
		if value, ok := projectIAMDecisions.Load(e.config); ok {
			if raw, ok := value.(map[string]string)[tuple.Permission]; ok {
				return 200, projectDecision(raw, tuple.Principal, tuple.FullResourceName)
			}
		}
	}
	value, _ := iamContextRows.Load(e.config)
	rows, _ := value.([]backupAccessSDKFixture)
	for _, row := range rows {
		p := row.Target.Probe
		if p.Principal != tuple.Principal || p.FullResourceName != tuple.FullResourceName || p.Permission != tuple.Permission {
			continue
		}
		if tuple.ConditionContext != nil && (p.ResourceName != tuple.ConditionContext.Resource.Name || p.ResourceService != tuple.ConditionContext.Resource.Service || p.ResourceType != tuple.ConditionContext.Resource.Type) {
			continue
		}
		// The legacy interpreter logs each program call.
		if log, err := os.OpenFile(filepath.Join(e.config, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			_, _ = log.WriteString("sdk-context\n")
			_ = log.Close()
		}
		return 200, contextDecisionResponse(row.Response)
	}
	// Fixtures that answer project-level checks from one program are called
	// with the closed request the legacy project IAM program received; its
	// recorded tuple reaches the reader unchanged.
	if project, ok := strings.CutPrefix(tuple.FullResourceName, "//cloudresourcemanager.googleapis.com/projects/"); ok && tuple.ConditionContext == nil {
		target, _ := json.Marshal(ProjectIAMRequest{Account: tuple.Principal, Project: project, Permission: tuple.Permission})
		if out, ok, err := e.runFixtureProgram(r, sdkProjectIAMProgram, target); ok {
			if err != nil {
				return 503, compositeGoogleError(503, "fixture provider failure")
			}
			return 200, recordedDecision(string(out))
		}
	}
	// Fixtures that answer every contextual check from one program (rather than
	// exact registered rows) are called as the legacy context program was.
	if tuple.ConditionContext != nil {
		c := tuple.ConditionContext.Resource
		target, _ := json.Marshal(sdkIAMContextTarget{Account: tuple.Principal, Probe: IAMProbe{Principal: tuple.Principal, Permission: tuple.Permission, FullResourceName: tuple.FullResourceName, ResourceName: c.Name, ResourceService: c.Service, ResourceType: c.Type}})
		if out, ok, err := e.runFixtureProgram(r, sdkIAMContextProgram, target); ok {
			if err != nil {
				return 503, compositeGoogleError(503, "fixture provider failure")
			}
			if selected, ok := selectContextDecision(out, tuple.Permission, c.Name); ok {
				return 200, contextDecisionResponse(string(selected))
			}
		}
	}
	e.mu.Lock()
	e.unhandled = append(e.unhandled, "troubleshoot without registered decision: "+tuple.Principal+" "+tuple.Permission+" "+tuple.FullResourceName)
	e.mu.Unlock()
	return 501, compositeGoogleError(501, "no registered decision")
}

// withFormat adds the request's field mask as the gcloud projection, so a
// response scripted for that exact projection is selected as before.
func withFormat(r *http.Request, args ...string) []string {
	if fields := r.URL.Query().Get("fields"); fields != "" {
		args = append(args, "--format=json("+fields+")")
	}
	return args
}

// computeDescribe maps a Compute collection to its gcloud describe group.
var computeDescribe = map[string][]string{
	"instances": {"compute", "instances"}, "disks": {"compute", "disks"}, "addresses": {"compute", "addresses"},
	"operations": {"compute", "operations"}, "firewalls": {"compute", "firewall-rules"}, "networks": {"compute", "networks"},
	"subnetworks": {"compute", "networks", "subnets"}, "routers": {"compute", "routers"}, "images": {"compute", "images"},
}

func (e *gcloudEmulation) register() {
	const compute = `/compute/v1/projects/([a-z0-9-]+)`
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/global/images/family/([a-z0-9-]+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "compute", "images", "describe-from-family", m[2], "--project="+m[1])
	}, gcloudObject)
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/(global|regions/[a-z0-9-]+|zones/[a-z0-9-]+)/([A-Za-z]+)/([A-Za-z0-9._-]+)`, func(m []string, r *http.Request) []string {
		group, ok := computeDescribe[m[3]]
		if !ok {
			return []string{"unknown", m[3]}
		}
		args := append(append([]string{}, group...), "describe", m[4])
		switch scope := m[2]; {
		case strings.HasPrefix(scope, "zones/"):
			args = append(args, "--zone="+strings.TrimPrefix(scope, "zones/"))
		case strings.HasPrefix(scope, "regions/"):
			args = append(args, "--region="+strings.TrimPrefix(scope, "regions/"))
		default:
			args = append(args, "--global")
		}
		return withFormat(r, args...)
	}, gcloudObject)
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/global/operations`, func(_ []string, r *http.Request) []string {
		return []string{"compute", "operations", "list", "--filter=" + r.URL.Query().Get("filter")}
	}, gcloudItems("items"))
	e.route(http.MethodGet, "compute.googleapis.com", compute, func(_ []string, r *http.Request) []string {
		return withFormat(r, "compute", "project-info", "describe")
	}, gcloudObject)
	e.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+|-)/serviceAccounts/([^/:]+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "iam", "service-accounts", "describe", m[2])
	}, gcloudObject)
	e.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+)/roles/([A-Za-z0-9_.]+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "iam", "roles", "describe", m[2])
	}, gcloudObject)
	e.route(http.MethodGet, "iam.googleapis.com", `/v1/roles/([A-Za-z0-9_.]+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "iam", "roles", "describe", "roles/"+m[1])
	}, gcloudObject)
	e.route(http.MethodGet, "iam.googleapis.com", `/v2/policies/([^/]+)/denypolicies/([a-z0-9-]+)`, func(m []string, r *http.Request) []string {
		// The attachment point arrives URL-encoded in one path segment.
		attachment, err := url.PathUnescape(m[1])
		if err != nil {
			attachment = m[1]
		}
		return withFormat(r, "iam", "policies", "get", m[2], "--attachment-point="+attachment, "--kind=denypolicies")
	}, gcloudObject)
	e.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b/([a-z0-9._-]+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "storage", "buckets", "describe", "gs://"+m[1])
	}, gcloudObject)
	e.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b/([a-z0-9._-]+)/o/(.+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "storage", "objects", "describe", "gs://"+m[1]+"/"+m[2])
	}, gcloudObjectRows)
	e.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets/([A-Za-z0-9_-]+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "secrets", "describe", m[2])
	}, gcloudObject)
	e.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets/([A-Za-z0-9_-]+)/versions`, func(m []string, _ *http.Request) []string {
		return []string{"secrets", "versions", "list", m[2]}
	}, gcloudItems("versions"))
	e.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets/([A-Za-z0-9_-]+)/versions/latest`, func(m []string, r *http.Request) []string {
		return withFormat(r, "secrets", "versions", "describe", "latest", "--secret="+m[2])
	}, gcloudObject)
	e.route(http.MethodPost, "cloudresourcemanager.googleapis.com", `/v1/projects/([a-z0-9-]+):getIamPolicy`, func(m []string, r *http.Request) []string {
		return withFormat(r, "projects", "get-iam-policy", m[1])
	}, gcloudObject)
	e.route(http.MethodPost, "cloudresourcemanager.googleapis.com", `/v1/projects/([a-z0-9-]+):getAncestry`, func(m []string, _ *http.Request) []string {
		return []string{"projects", "get-ancestors", m[1]}
	}, func(output []byte) (any, error) {
		var rows []struct{ ID, Type string }
		if err := json.Unmarshal(output, &rows); err != nil {
			return nil, err
		}
		ancestors := []any{}
		for _, row := range rows {
			ancestors = append(ancestors, map[string]any{"resourceId": map[string]any{"type": row.Type, "id": row.ID}})
		}
		return map[string]any{"ancestor": ancestors}, nil
	})
	e.route(http.MethodPost, "cloudresourcemanager.googleapis.com", `/v1/projects/([a-z0-9-]+):getEffectiveOrgPolicy`, func(_ []string, r *http.Request) []string {
		var input struct{ Constraint string }
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &input)
		return []string{"resource-manager", "org-policies", "describe", strings.TrimPrefix(input.Constraint, "constraints/"), "--effective"}
	}, gcloudObject)
	e.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v3/tagKeys/([0-9]+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "resource-manager", "tags", "keys", "describe", "tagKeys/"+m[1])
	}, gcloudObject)
	e.route(http.MethodGet, "storagetransfer.googleapis.com", `/v1/transferJobs/([A-Za-z0-9._-]+)`, func(m []string, _ *http.Request) []string {
		return []string{"transfer", "jobs", "describe", "transferJobs/" + m[1], "--format=json"}
	}, gcloudObject)
	// Tag bindings are listed on the regional endpoint of the bound resource.
	e.route(http.MethodGet, "([a-z0-9-]+)-cloudresourcemanager.googleapis.com", `/v3/tagBindings`, func(_ []string, r *http.Request) []string {
		location, _, _ := strings.Cut(r.URL.Host, "-cloudresourcemanager.")
		return []string{"resource-manager", "tags", "bindings", "list", "--parent=" + r.URL.Query().Get("parent"), "--location=" + location, "--format=json"}
	}, gcloudItems("tagBindings"))
	e.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v3/tagValues/([0-9]+)`, func(m []string, r *http.Request) []string {
		return withFormat(r, "resource-manager", "tags", "values", "describe", "tagValues/"+m[1])
	}, gcloudObject)
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/zones/([a-z0-9-]+)/operations`, func(m []string, r *http.Request) []string {
		return []string{"compute", "operations", "list", "--zones=" + m[2], "--filter=" + r.URL.Query().Get("filter")}
	}, gcloudItems("items"))
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/regions/([a-z0-9-]+)/routers/([A-Za-z0-9._-]+)/getNatIpInfo`, func(m []string, _ *http.Request) []string {
		return []string{"compute", "routers", "get-nat-ip-info", m[3], "--region=" + m[2]}
	}, gcloudObject)
	e.route(http.MethodGet, "oslogin.googleapis.com", `/v1/users/([^/]+)/loginProfile`, fixedArgv("compute", "os-login", "describe-profile"), gcloudObject)
	e.route(http.MethodGet, "www.googleapis.com", `/oauth2/v2/userinfo`, fixedArgv("auth", "list"), func(output []byte) (any, error) {
		var accounts []struct{ Account string }
		if err := json.Unmarshal(output, &accounts); err != nil || len(accounts) == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return map[string]any{"email": accounts[0].Account, "verified_email": true}, nil
	})
	e.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v1/projects/([a-z0-9-]+)`, func(m []string, _ *http.Request) []string {
		return []string{"projects", "describe", m[1]}
	}, func(output []byte) (any, error) {
		var project struct {
			ProjectNumber string `json:"projectNumber"`
		}
		if json.Unmarshal(output, &project) == nil {
			e.mu.Lock()
			e.projectNumber = project.ProjectNumber
			e.mu.Unlock()
		}
		return gcloudObject(output)
	})
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/zones/([a-z0-9-]+)/instanceSettings`, func(m []string, r *http.Request) []string {
		return withFormat(r, "compute", "project-zonal-metadata", "describe", "--zone="+m[2])
	}, zonalSettings)
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/zones/([a-z0-9-]+)/instances/([A-Za-z0-9._-]+)/serialPort`, func(m []string, r *http.Request) []string {
		return []string{"compute", "instances", "get-serial-port-output", m[3], "--zone=" + m[2], "--port=" + r.URL.Query().Get("port"), "--start=" + r.URL.Query().Get("start")}
	}, gcloudObject)
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/global/routes`, func(_ []string, r *http.Request) []string {
		args := []string{"compute", "routes", "list"}
		if filter := r.URL.Query().Get("filter"); filter != "" {
			args = append(args, "--filter="+filter)
		}
		return args
	}, gcloudItems("items"))
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/regions/([a-z0-9-]+)/subnetworks`, func(m []string, r *http.Request) []string {
		args := []string{"compute", "networks", "subnets", "list", "--regions=" + m[2]}
		if filter := r.URL.Query().Get("filter"); filter != "" {
			args = append(args, "--filter="+filter)
		}
		return args
	}, gcloudItems("items"))
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/regions/([a-z0-9-]+)/operations`, func(m []string, r *http.Request) []string {
		return []string{"compute", "operations", "list", "--regions=" + m[2], "--filter=" + r.URL.Query().Get("filter")}
	}, gcloudItems("items"))
	e.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+|-)/serviceAccounts/([^/:]+)/keys`, func(m []string, _ *http.Request) []string {
		return []string{"iam", "service-accounts", "keys", "list", "--iam-account=" + m[2], "--managed-by=user"}
	}, gcloudItems("keys"))
	e.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets/([A-Za-z0-9_-]+):getIamPolicy`, func(m []string, _ *http.Request) []string {
		return []string{"secrets", "get-iam-policy", m[2]}
	}, gcloudObject)
	e.route(http.MethodPost, "cloudresourcemanager.googleapis.com", `/v2/folders/([0-9]+):getIamPolicy`, func(m []string, _ *http.Request) []string {
		return []string{"resource-manager", "folders", "get-iam-policy", m[1]}
	}, gcloudObject)
	e.route(http.MethodPost, "cloudresourcemanager.googleapis.com", `/v1/organizations/([0-9]+):getIamPolicy`, func(m []string, _ *http.Request) []string {
		return []string{"organizations", "get-iam-policy", m[1]}
	}, gcloudObject)
	e.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b/([a-z0-9._-]+)/iam`, func(m []string, _ *http.Request) []string {
		return []string{"storage", "buckets", "get-iam-policy", "gs://" + m[1]}
	}, gcloudObject)
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/regions`, fixedArgv("compute", "regions", "list"), gcloudItems("items"))
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/zones`, fixedArgv("compute", "zones", "list"), gcloudItems("items"))
	e.route(http.MethodGet, "compute.googleapis.com", compute+`/zones/([a-z0-9-]+)/machineTypes`, func(m []string, _ *http.Request) []string {
		return []string{"compute", "machine-types", "list", "--zones=" + m[2]}
	}, gcloudItems("items"))
	for collection, args := range map[string][]string{
		"subnetworks": {"compute", "networks", "subnets", "list"}, "routers": {"compute", "routers", "list"},
		"instances": {"compute", "instances", "list"}, "disks": {"compute", "disks", "list"},
		"addresses": {"compute", "addresses", "list"}, "resourcePolicies": {"compute", "resource-policies", "list"},
		"forwardingRules": {"compute", "forwarding-rules", "list"},
	} {
		e.route(http.MethodGet, "compute.googleapis.com", compute+`/aggregated/`+collection, aggregatedArgv(collection, args), gcloudAggregated(collection))
	}
	for collection, args := range map[string][]string{
		"networks": {"compute", "networks", "list"}, "firewalls": {"compute", "firewall-rules", "list"},
		"snapshots": {"compute", "snapshots", "list"},
	} {
		e.route(http.MethodGet, "compute.googleapis.com", compute+`/global/`+collection, fixedArgv(args...), gcloudItems("items"))
	}
	e.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+)/serviceAccounts`, fixedArgv("iam", "service-accounts", "list"), gcloudItems("accounts"))
	// Service-account allow policies: the transfer delegation reads by unique
	// ID with the full policy; other readers name the account by email.
	e.route(http.MethodPost, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+|-)/serviceAccounts/([^/:]+):getIamPolicy`, func(m []string, _ *http.Request) []string {
		if iamUniqueIDPattern.MatchString(m[2]) {
			return []string{"iam", "service-accounts", "get-iam-policy", m[2], "--format=json"}
		}
		return []string{"iam", "service-accounts", "get-iam-policy", m[2], iamPolicyFields}
	}, gcloudObject)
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
	// The executions of one job (bootstrap activity): the regional host names
	// the region and the label selector names the job, as the legacy
	// `run jobs executions list --region --job` did.
	e.route(http.MethodGet, "[a-z0-9-]+-run.googleapis.com", `/apis/run.googleapis.com/v1/namespaces/([a-z0-9-]+)/executions`, func(m []string, r *http.Request) []string {
		region, _, _ := strings.Cut(r.URL.Host, "-run.")
		job := strings.TrimPrefix(r.URL.Query().Get("labelSelector"), "run.googleapis.com/job = ")
		return []string{"run", "jobs", "executions", "list", "--region=" + region, "--job=" + job, "--project=" + m[1]}
	}, gcloudItems("items"))
	e.route(http.MethodGet, "cloudscheduler.googleapis.com", `/v1/projects/([a-z0-9-]+)/locations/([a-z0-9-]+)/jobs`, fixedArgv("scheduler", "jobs", "list"), gcloudItems("jobs"))
	e.route(http.MethodGet, "cloudscheduler.googleapis.com", `/v1/projects/([a-z0-9-]+)/locations`, fixedArgv("scheduler", "locations", "list", "--format=json(locationId)"), gcloudItems("locations"))
	e.route(http.MethodGet, "cloudscheduler.googleapis.com", `/v1/projects/([a-z0-9-]+)/locations/([a-z0-9-]+)/jobs/([A-Za-z0-9_-]+)`, func(m []string, _ *http.Request) []string {
		return []string{"scheduler", "jobs", "describe", m[3], "--location=" + m[2], "--format=" + backupSchedulerProjection}
	}, gcloudObject)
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

// emulationRequestHook observes each emulated API request before it is
// answered, as processTrace observes legacy processes (tests may block in it).
var emulationRequestHook func(*http.Request)

func (e *gcloudEmulation) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := e.roundTrip(r)
	if err != nil || response == nil || !livePowerPending() || r.URL.Host != "compute.googleapis.com" || !instancePowerOperationRead(r) {
		return response, err
	}
	return liveRunningOperation(response)
}

// instancePowerOperationRead is a VM stop/start request or a zonal
// operation read, whose answer reports a still-running emulated power change.
func instancePowerOperationRead(r *http.Request) bool {
	if r.Method == http.MethodPost {
		return instancePowerPath.MatchString(r.URL.EscapedPath())
	}
	return r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/zones/") && strings.Contains(r.URL.Path, "/operations/")
}

// liveRunningOperation rewrites a finished emulated operation as RUNNING
// (no end time, progress 0), as the live API reports it until it is done.
func liveRunningOperation(response *http.Response) (*http.Response, error) {
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		return nil, err
	}
	var operation map[string]any
	decodeErr := json.Unmarshal(raw, &operation)
	_, hasStatus := operation["status"]
	if response.StatusCode != http.StatusOK || decodeErr != nil || !hasStatus {
		response.Body = io.NopCloser(bytes.NewReader(raw))
		return response, nil
	}
	operation["status"], operation["progress"] = "RUNNING", 0
	delete(operation, "endTime")
	rewritten, err := json.Marshal(operation)
	if err != nil {
		return nil, err
	}
	response.Body = io.NopCloser(bytes.NewReader(rewritten))
	response.ContentLength = int64(len(rewritten))
	if response.Header == nil {
		response.Header = http.Header{}
	}
	response.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
	return response, nil
}

func (e *gcloudEmulation) roundTrip(r *http.Request) (*http.Response, error) {
	if hook := emulationRequestHook; hook != nil {
		hook(r)
	}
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
	// Live-timings tests delay every emulated request like the live provider.
	if latency := time.Duration(liveEmulationLatencyNanos.Load()); latency > 0 {
		liveCountRequest(r)
		// Live identity checks took about a sixth of other calls (as in the
		// composite fake).
		if r.URL.Host == "www.googleapis.com" {
			latency /= 6
		}
		if !liveTimingsDelay(r.Context(), latency) {
			return nil, r.Context().Err()
		}
		// Reads of compute resources wait for a running emulated resize, as
		// polling the live operation until done would. A running VM stop or
		// start is instead reported RUNNING by its operation reads (below).
		if r.Method == http.MethodGet && r.URL.Host == "compute.googleapis.com" &&
			(strings.Contains(r.URL.Path, "/instances/") || strings.Contains(r.URL.Path, "/disks/") || strings.Contains(r.URL.Path, "/operations/")) &&
			!liveOperationWait(r.Context()) {
			return nil, r.Context().Err()
		}

		// Fixture programs that answer this request must not delay it again.
		r = r.WithContext(context.WithValue(r.Context(), providerLatencyApplied{}, true))
	}
	if filepath.Base(e.config) == "timeout" {
		// A stalled provider: no answer arrives before the caller's bound
		// ends. Production must report the expiry as a process failure.
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(time.Minute):
			e.t.Errorf("stalled provider request carried no deadline: %s %s%s", r.Method, r.URL.Host, r.URL.Path)
			return nil, errors.New("stalled provider request carried no deadline")
		}
	}
	if p := e.lockFixture(); p != nil {
		if status, body, ok := p.serve(r); ok {
			if status == 200 {
				body = compositeProject(body, r.URL.Query().Get("fields"))
			}
			return respond(status, body)
		}
	}
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/storage/v1/b/") {
		return respond(e.objectUpload(r))
	}
	if status, body, ok := e.serviceUsage(r); ok {
		return respond(status, body)
	}
	if m := diskResizePath.FindStringSubmatch(r.URL.EscapedPath()); m != nil && r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost {
		return respond(e.diskResize(r, m[1], m[2], m[3]))
	}
	if status, body, ok := e.firewallInsert(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.networkInsert(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.subnetInsertNamed(r, ""); ok {
		return respond(status, body)
	}
	if status, body, ok := e.diskInsert(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.routerInsertNamed(r, nil); ok {
		return respond(status, body)
	}
	if status, body, ok := e.addressInsertNamed(r, nil); ok {
		return respond(status, body)
	}
	if status, body, ok := e.instanceInsertNamed(r, nil); ok {
		return respond(status, body)
	}
	if status, body, ok := e.identityInsert(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.reviewedBucketInsert(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.backupStorageInsert(r, ""); ok {
		return respond(status, body)
	}
	if status, body, ok := e.escrowInsert(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.hostAccessBinding(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.monitoringInsert(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.osloginSign(r); ok {
		return respond(status, body)
	}
	if status, body, ok := e.instancePower(r); ok {
		return respond(status, body)
	}
	if r.URL.Host == "storagetransfer.googleapis.com" {
		if state, ok := e.fixtureState(); ok && state.MaintenanceDRJob != "" {
			if status, body, ok := maintenanceDRCatchUpFake(r, state.MaintenanceDRJob); ok {
				return respond(status, body)
			}
		}
	}
	if status, body, ok := e.bucketNameInventory(r); ok {
		return respond(status, body)
	}
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && r.URL.Query().Get("generation") == "" {
		if state, ok := e.fixtureState(); ok {
			if status, body, ok := e.storageInventoryRead(r, state.GrowthReadReplies); ok {
				return respond(status, body)
			}
		}
	}
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && r.URL.Query().Get("generation") != "" {
		if state, ok := e.fixtureState(); ok {
			if status, body, ok := e.restoreObjectRead(r, state.GrowthReadReplies); ok {
				if media, isMedia := body.(compositeMedia); isMedia {
					return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/octet-stream"}}, ContentLength: int64(len(media.data)), Body: io.NopCloser(bytes.NewReader(media.data)), Request: r}, nil
				}
				return respond(status, body)
			}
		}
	}
	if r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodDelete {
		if status, body, ok := e.numericDelete(r); ok {
			return respond(status, body)
		}
	}
	// Only the record reader's projection was served by the record-read program.
	if m := objectMediaPath.FindStringSubmatch(r.URL.Path); m != nil && r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && r.URL.Query().Get("alt") != "media" && r.URL.Query().Get("fields") == recordMetadataFields {
		if status, body, ok := e.recordMetadata(r, m[1], m[2]); ok {
			return respond(status, body)
		}
	}
	if r.URL.Host == "cloudbilling.googleapis.com" && r.Method == http.MethodGet {
		if m := billingSKUPath.FindStringSubmatch(r.URL.Path); m != nil {
			return respond(e.pricingPage(r, m[1]))
		}
	}
	if r.URL.Host == "policytroubleshooter.googleapis.com" && r.Method == http.MethodPost && r.URL.Path == "/v3beta/iam:troubleshoot" {
		status, body := e.troubleshoot(r)
		if status == 200 {
			body = compositeProject(body, r.URL.Query().Get("fields"))
		}
		if os.Getenv("CTRLDB_EMULATION_LOG") != "" {
			out, _ := json.Marshal(body)
			e.t.Logf("gcloud emulation: troubleshoot fields=%s -> %d %.400s", r.URL.Query().Get("fields"), status, out)
		}
		return respond(status, body)
	}
	if status, body, ok := e.controlDeletePermission(r); ok {
		return respond(status, body)
	}
	// Object downloads are the legacy pinned `storage cat`; its output is the
	// raw object content, served with Cloud Storage's media headers.
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && r.URL.Query().Get("alt") == "media" {
		if m := objectMediaPath.FindStringSubmatch(r.URL.Path); m != nil {
			generation := r.URL.Query().Get("generation")
			args := []string{"storage", "cat", "gs://" + m[1] + "/" + m[2] + "#" + generation}
			// Record the request scope as every other emulated call does.
			if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
				var rows []struct{ Account string }
				if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
					args = append(args, "--account="+rows[0].Account)
				}
			}
			if project := r.Header.Get("X-Goog-User-Project"); project != "" {
				args = append(args, "--project="+project)
			}
			stdout, _, exit := readHelperResponseLogged(e.config, args, true)
			if exit != 0 {
				return respond(404, compositeGoogleError(404, "object generation not found"))
			}
			response := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/octet-stream"}, "Content-Length": []string{strconv.Itoa(len(stdout))}, "X-Goog-Generation": []string{generation}}, ContentLength: int64(len(stdout)), Body: io.NopCloser(strings.NewReader(stdout)), Request: r}
			return response, nil
		}
	}
	for _, route := range e.routes {
		if route.method != r.Method || !route.host.MatchString(r.URL.Host) {
			continue
		}
		match := route.path.FindStringSubmatch(r.URL.Path)
		if match == nil {
			continue
		}
		args := route.argv(match, r)
		// Every emulated request is a provider call: record it with the account
		// and project scope the legacy transport bound to each command.
		if accounts, _, code := readHelperResponseLogged(e.config, []string{"auth", "list"}, false); code == 0 {
			var rows []struct{ Account string }
			if json.Unmarshal([]byte(accounts), &rows) == nil && len(rows) > 0 {
				args = append(args, "--account="+rows[0].Account)
			}
		}
		if project := projectInPath.FindStringSubmatch(r.URL.Path); project != nil {
			args = append(args, "--project="+project[1])
		} else if project := r.URL.Query().Get("projectId"); project != "" {
			// Storage Transfer names the project as a query parameter.
			args = append(args, "--project="+project)
		}
		stdout, _, exit := readHelperResponseLogged(e.config, args, true)
		if os.Getenv("CTRLDB_EMULATION_LOG") != "" {
			e.t.Logf("gcloud emulation: %s %s%s -> %v exit=%d out=%.200s", r.Method, r.URL.Host, r.URL.Path, args, exit, stdout)
		}
		if exit != 0 {
			return respond(503, compositeGoogleError(503, "fixture provider failure"))
		}
		body, err := route.wrap([]byte(stdout))
		if err != nil {
			// Malformed fixture output reaches the client as malformed JSON.
			return respond(200, stdout)
		}
		if status, ok := body.(emulatedStatus); ok {
			if status.code != http.StatusOK {
				return respond(status.code, status.body)
			}
			body = status.body
		}
		if rawDeviates([]byte(stdout)) {
			// A duplicate key would vanish in re-encoding; the provider
			// fault reaches the client byte for byte.
			return respond(200, stdout)
		}
		return respond(200, compositeProject(body, r.URL.Query().Get("fields")))
	}
	e.mu.Lock()
	e.unhandled = append(e.unhandled, r.Method+" "+r.URL.Host+r.URL.Path+"?"+r.URL.RawQuery)
	e.mu.Unlock()
	return respond(501, compositeGoogleError(501, "gcloud emulation has no translation"))
}

var lockPermissionPath = regexp.MustCompile(`^/storage/v1/b/([a-z0-9._-]+)/o/locks/([^/]+)\.json/iam/testPermissions$`)

// controlDeletePermission answers the exact lock-object permission test from
// the fixture's legacy permission program, called with the closed target the
// legacy reader used (account, quota project, the project number of the last
// identity read, bucket and environment). The program's envelope carries the
// Storage response; a failed program is a provider failure. ok is false for
// any other request.
func (e *gcloudEmulation) controlDeletePermission(r *http.Request) (int, any, bool) {
	m := lockPermissionPath.FindStringSubmatch(r.URL.Path)
	if m == nil || r.URL.Host != "storage.googleapis.com" || r.Method != http.MethodGet {
		return 0, nil, false
	}
	e.mu.Lock()
	number := e.projectNumber
	e.mu.Unlock()
	target, _ := json.Marshal(sdkControlDeletePermissionTarget{Account: e.emulationAccount(), Project: r.Header.Get("X-Goog-User-Project"), ProjectNumber: number, Bucket: m[1], Environment: m[2]})
	out, ok, err := e.runFixtureProgram(r, sdkControlDeletePermissionProgram, target)
	if !ok || err != nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	var envelope struct {
		Response json.RawMessage `json:"response"`
	}
	if json.Unmarshal(out, &envelope) != nil || len(envelope.Response) == 0 {
		// Malformed program output reaches the client unchanged.
		return 200, string(out), true
	}
	return 200, envelope.Response, true
}

func (e *gcloudEmulation) requireHandled(t *testing.T) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.unhandled) > 0 {
		t.Errorf("gcloud emulation received %d untranslated requests:\n%s", len(e.unhandled), strings.Join(e.unhandled, "\n"))
	}
}

// serve answers the requests the lock fixture scripted; ok is false for any
// other request.
func (p *lockFixtureProvider) serve(r *http.Request) (int, any, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case r.URL.Host == "storage.googleapis.com" && r.URL.Path == "/storage/v1/b/"+p.bucket+"/o/"+p.object && r.URL.Query().Get("alt") != "media":
		p.metadataReads++
		if p.denied {
			return 403, compositeGoogleError(403, "denied"), true
		}
		rows := p.before
		if p.metadataReads > 1 {
			rows = p.after
		}
		if p.metadataFile != "" {
			raw, err := os.ReadFile(p.metadataFile)
			if err != nil {
				return 503, compositeGoogleError(503, "fixture metadata unavailable"), true
			}
			rows = string(raw)
		}
		status, body := lockMetadata(rows)
		return status, body, true
	case r.URL.Host == "cloudresourcemanager.googleapis.com" && strings.HasPrefix(r.URL.Path, "/v1/projects/") && r.Method == http.MethodGet && p.mode == "identity-drift":
		p.projectReads++
		number := "123456789"
		if p.projectReads > 1 {
			number = "987654321"
		}
		return 200, map[string]any{"projectId": strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "projectNumber": number, "lifecycleState": "ACTIVE"}, true
	case r.URL.Host == "iam.googleapis.com" && strings.Contains(r.URL.Path, "/denypolicies/") && p.guard != nil:
		p.guardReads++
		switch {
		case p.mode == "guard-denied":
			return 403, compositeGoogleError(403, "denied"), true
		case p.mode == "guard-missing":
			return 404, compositeGoogleError(404, "deny policy not found"), true
		case p.guardMarker != "" && fileExists(p.guardMarker):
			return 200, p.changedGuard, true
		case p.mode == "guard-drift" && p.guardReads > 1:
			return 200, json.RawMessage(strings.ReplaceAll(string(p.guard), "original-policy-uid", "replacement-policy-uid")), true
		}
		return 200, p.guard, true
	}
	return 0, nil, false
}

// discoverFixtureRuntime publishes a fixture interpreter through `gcloud info`,
// as a supported installation would report it for the IAP tunnel pin check.
func discoverFixtureRuntime(t *testing.T, c *ReadClient, config, python string) {
	t.Helper()
	root := filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))
	info, err := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "586.0.0"}, "installation": map[string]string{"sdk_root": root}})
	if err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, config, "info", string(info), 0)
}

// fixtureInterpreter is the interpreter the fixture's scripted `gcloud info`
// names. The discovered runtime's python is the stable dispatcher that
// forwards to it, so fixtures replacing program behaviour write here.
func fixtureInterpreter(t *testing.T, config string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(config, "responses", "info"))
	var info struct {
		Basic struct {
			PythonLocation string `json:"python_location"`
		} `json:"basic"`
	}
	if err != nil || json.Unmarshal(raw, &info) != nil || !filepath.IsAbs(info.Basic.PythonLocation) {
		t.Fatal("fixture interpreter unavailable", err)
	}
	return info.Basic.PythonLocation
}

// rawDeviates reports JSON output with a duplicate object key at any depth, a
// provider fault that re-encoding would hide. (Fields beyond a request's mask
// are ordinary fixture supersets; the projection trims them as the API does.)
func rawDeviates(output []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(output))
	var keys []map[string]bool
	var expectKey []bool
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				keys, expectKey = append(keys, map[string]bool{}), append(expectKey, true)
				continue
			case '[':
				keys, expectKey = append(keys, nil), append(expectKey, false)
				continue
			default:
				keys, expectKey = keys[:len(keys)-1], expectKey[:len(expectKey)-1]
			}
		} else if name, ok := tok.(string); ok {
			if n := len(keys); n > 0 && keys[n-1] != nil && expectKey[n-1] {
				if keys[n-1][name] {
					return true
				}
				keys[n-1][name], expectKey[n-1] = true, false
				continue
			}
		}
		// A value completed: the enclosing object expects its next key.
		if n := len(keys); n > 0 && keys[n-1] != nil {
			expectKey[n-1] = true
		}
	}
}

// providerReads is the provider command log without identity reads. The
// legacy transport read identity once as a fixed prefix; the official clients
// confirm identity before each call, so tests count only resource reads.
func providerReads(t *testing.T, sdk string) []string {
	t.Helper()
	var reads []string
	for _, line := range providerCommandLog(t, sdk) {
		if !strings.HasPrefix(line, "auth list") && !strings.HasPrefix(line, "projects describe ") {
			reads = append(reads, line)
		}
	}
	return reads
}

// sameOperation reports whether got is the recorded operation want: the
// official client keeps the API bytes for its projection (field set and order
// differ from the fixture text), so every field it kept must equal the
// recorded value and the identifying fields must be present.
func sameOperation(got, want []byte) bool {
	var g, w map[string]any
	if json.Unmarshal(got, &g) != nil || json.Unmarshal(want, &w) != nil || len(g) == 0 {
		return false
	}
	for _, key := range []string{"id", "name", "status", "targetId"} {
		if _, ok := g[key]; !ok && w[key] != nil {
			return false
		}
	}
	for key, value := range g {
		if !reflect.DeepEqual(value, w[key]) {
			return false
		}
	}
	return true
}

// requireBracketedReads checks the provider calls of one observation: exactly
// reads calls of the inventory command after an identity read and, when
// closing, before a final project identity read. Per-call
// credential checks between them depend on the transport and are not counted.
func requireBracketedReads(t *testing.T, calls []string, inventory string, reads int, closing bool) {
	t.Helper()
	n := 0
	for _, call := range calls {
		if strings.Contains(call, inventory) {
			n++
		}
	}
	identity := func(call string) bool {
		return strings.HasPrefix(call, "info ") || strings.HasPrefix(call, "auth list") || strings.HasPrefix(call, "projects describe ")
	}
	if n != reads || len(calls) < 2 || !identity(calls[0]) || (closing && !strings.HasPrefix(calls[len(calls)-1], "projects describe ")) {
		t.Fatal("missing repeated reads", calls)
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// zonalSettings converts gcloud's projected zonal metadata (item keys joined
// by commas, or an item count) to the API's key/value item map.
func zonalSettings(output []byte) (any, error) {
	var settings map[string]any
	if err := json.Unmarshal(output, &settings); err != nil {
		return nil, err
	}
	metadata, ok := settings["metadata"].(map[string]any)
	if !ok {
		return settings, nil
	}
	items := map[string]string{}
	switch v := metadata["items"].(type) {
	case string:
		for _, key := range strings.Split(v, ",") {
			if key != "" {
				items[key] = ""
			}
		}
	case float64:
		for i := 0; i < int(v); i++ {
			items["item-"+strconv.Itoa(i)] = ""
		}
	default:
		return settings, nil
	}
	metadata["items"] = items
	return settings, nil
}

// reviewedInstanceBody mirrors the closed reviewed VM body
// (provision.instanceInsertBody) so the emulation can restore its canonical
// form, which the legacy program and fixture validate byte for byte.
type reviewedInstanceBody struct {
	Name               string            `json:"name"`
	MachineType        string            `json:"machineType"`
	CanIPForward       bool              `json:"canIpForward"`
	DeletionProtection bool              `json:"deletionProtection"`
	Labels             map[string]string `json:"labels"`
	Tags               struct {
		Items []string `json:"items"`
	} `json:"tags"`
	Disks []struct {
		Source     string `json:"source"`
		DeviceName string `json:"deviceName"`
		Boot       bool   `json:"boot"`
		AutoDelete bool   `json:"autoDelete"`
		Type       string `json:"type"`
		Mode       string `json:"mode"`
		Interface  string `json:"interface"`
	} `json:"disks"`
	NetworkInterfaces []struct {
		Network       string            `json:"network"`
		Subnetwork    string            `json:"subnetwork"`
		NetworkIP     string            `json:"networkIP"`
		StackType     string            `json:"stackType"`
		AccessConfigs []json.RawMessage `json:"accessConfigs"`
	} `json:"networkInterfaces"`
	Metadata struct {
		Items []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"items"`
	} `json:"metadata"`
	ServiceAccounts []struct {
		Email  string   `json:"email"`
		Scopes []string `json:"scopes"`
	} `json:"serviceAccounts"`
	Scheduling struct {
		AutomaticRestart  bool   `json:"automaticRestart"`
		OnHostMaintenance string `json:"onHostMaintenance"`
		Preemptible       bool   `json:"preemptible"`
		ProvisioningModel string `json:"provisioningModel"`
	} `json:"scheduling"`
	ShieldedInstanceConfig struct {
		SecureBoot bool `json:"enableSecureBoot"`
		VTPM       bool `json:"enableVtpm"`
		Integrity  bool `json:"enableIntegrityMonitoring"`
	} `json:"shieldedInstanceConfig"`
	ReservationAffinity struct {
		ConsumeReservationType string `json:"consumeReservationType"`
	} `json:"reservationAffinity"`
}

var instanceInsertPath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/zones/([a-z0-9-]+)/instances$`)

// instanceInsertNamed rebuilds the closed VM target: numeric disk, network
// and subnet IDs from the request links (when the links are numeric), their
// reviewed name links restored from names, body in canonical reviewed form.
func (e *gcloudEmulation) instanceInsertNamed(r *http.Request, names map[string]string) (int, any, bool) {
	m := instanceInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "compute.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body reviewedInstanceBody
	if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Disks) != 2 || len(body.NetworkInterfaces) != 1 {
		return 400, compositeGoogleError(400, "invalid instance"), true
	}
	last := func(link string) string { return link[strings.LastIndex(link, "/")+1:] }
	restore := func(link string) (string, string) {
		id := last(link)
		if !validNetworkID(id) {
			return link, ""
		}
		if name := names[id]; name != "" {
			return link[:strings.LastIndex(link, "/")+1] + name, id
		}
		return link, id
	}
	nic := &body.NetworkInterfaces[0]
	var target sdkInstanceInsertTarget
	body.Disks[0].Source, target.BootDiskID = restore(body.Disks[0].Source)
	body.Disks[1].Source, target.DataDiskID = restore(body.Disks[1].Source)
	nic.Network, target.NetworkID = restore(nic.Network)
	nic.Subnetwork, target.SubnetID = restore(nic.Subnetwork)
	if nic.AccessConfigs == nil {
		nic.AccessConfigs = []json.RawMessage{}
	}
	target.Body, _ = json.Marshal(body)
	target.Account, target.Project, target.Zone, target.RequestID = e.emulationAccount(), m[1], m[2], r.URL.Query().Get("requestId")
	raw, _ := json.Marshal(target)
	return e.runInsertProgram(r, instanceInsertProgram, raw, "compute instances create "+body.Name+" --zone="+m[2]+" --account="+target.Account+" --project="+m[1])
}

var identityInsertPath = regexp.MustCompile(`^/v1/projects/([a-z0-9-]+)/serviceAccounts$`)

// identityInsert serves a keyless service-account create from the fixture's
// legacy program. The API carries no request ID and the program never sent
// one, so the closed target gets a fixed placeholder; the resource ID comes
// from the reviewed display name.
func (e *gcloudEmulation) identityInsert(r *http.Request) (int, any, bool) {
	m := identityInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "iam.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body provisionedIdentityBody
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid identity"), true
	}
	canonical, _ := json.Marshal(body)
	account := e.emulationAccount()
	target, _ := json.Marshal(sdkIdentityInsertTarget{Account: account, Project: m[1], ResourceID: strings.TrimPrefix(body.ServiceAccount.DisplayName, "CtrlDB "), RequestID: "00000000-0000-4000-8000-000000000000", Body: canonical})
	return e.runInsertProgram(r, identityInsertProgram, target, "iam service-accounts create "+body.AccountID+" --account="+account+" --project="+m[1])
}

// reviewedBucketInsert serves a control or audit bucket insert from the
// fixture's legacy program with the body in its canonical reviewed form.
func (e *gcloudEmulation) reviewedBucketInsert(r *http.Request) (int, any, bool) {
	query := r.URL.Query()
	if r.URL.Host != "storage.googleapis.com" || r.Method != http.MethodPost || r.URL.EscapedPath() != "/storage/v1/b" || query.Get("fields") != reviewedBucketInsertFields {
		return 0, nil, false
	}
	if query.Get("enableObjectRetention") != "false" {
		return 400, compositeGoogleError(400, "unreviewed bucket insert"), true
	}
	var body provisionedControlBucketBody
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid bucket"), true
	}
	canonical, _ := json.Marshal(body)
	account := e.emulationAccount()
	target, _ := json.Marshal(sdkControlBucketInsertTarget{Account: account, Project: query.Get("project"), Body: canonical})
	return e.runInsertProgram(r, controlBucketInsertProgram, target, "storage buckets create gs://"+body.Name+" --account="+account+" --project="+query.Get("project"))
}

// backupStorageRoute reports whether r addresses one of the protected
// backup storage mutations (decided before the body is read).
func backupStorageRoute(r *http.Request) bool {
	path := r.URL.EscapedPath()
	switch r.Method {
	case http.MethodPost:
		return r.URL.Host == "cloudresourcemanager.googleapis.com" && (path == "/v3/tagKeys" || path == "/v3/tagValues") ||
			backupTagBindingHost.MatchString(r.URL.Host) && path == "/v3/tagBindings" ||
			r.URL.Host == "storage.googleapis.com" && path == "/storage/v1/b" && r.URL.Query().Get("fields") == backupBucketInsertFields ||
			r.URL.Host == "iam.googleapis.com" && strings.HasPrefix(r.URL.Path, "/v2/policies/") && strings.HasSuffix(r.URL.Path, "/denypolicies")
	case http.MethodPut:
		return r.URL.Host == "storage.googleapis.com" && strings.HasPrefix(path, "/storage/v1/b/") && strings.HasSuffix(path, "/iam")
	}
	return false
}

var backupTagBindingHost = regexp.MustCompile(`^([a-z]+(?:-[a-z]+)+[0-9]+)-cloudresourcemanager\.googleapis\.com$`)

// backupStorageInsert serves one protected backup storage mutation from the
// fixture's legacy program. The closed target is rebuilt from the request:
// the kind from the addressed collection and the reviewed body (the DR tag
// value is drTagValue), the binding location from the regional host, the
// deny parent from the path. The legacy program never sent a request ID, so
// the target gets a fixed placeholder. ok is false for other requests.
func (e *gcloudEmulation) backupStorageInsert(r *http.Request, drTagValue string) (int, any, bool) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		return 0, nil, false
	}
	query := r.URL.Query()
	path := r.URL.EscapedPath()
	if !backupStorageRoute(r) {
		return 0, nil, false
	}
	target := sdkBackupStorageTarget{Project: r.Header.Get("X-Goog-User-Project"), RequestID: "00000000-0000-4000-8000-000000000000"}
	raw, err := io.ReadAll(r.Body)
	var body map[string]any
	if err != nil || json.Unmarshal(raw, &body) != nil {
		return 400, compositeGoogleError(400, "invalid backup storage body"), true
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Host == "cloudresourcemanager.googleapis.com" && path == "/v3/tagKeys":
		target.Kind = "backup-tag-key"
	case r.Method == http.MethodPost && r.URL.Host == "cloudresourcemanager.googleapis.com" && path == "/v3/tagValues":
		target.Kind = "backup-tag-home"
		if body["shortName"] == "permanent-dr" {
			target.Kind = "backup-tag-dr"
		}
	case r.Method == http.MethodPost && backupTagBindingHost.MatchString(r.URL.Host) && path == "/v3/tagBindings":
		target.Kind, target.Location = "backup-tag-binding", backupTagBindingHost.FindStringSubmatch(r.URL.Host)[1]
		if drTagValue != "" && body["tagValue"] == drTagValue {
			target.Kind = "dr-backup-tag-binding"
		}
	case r.URL.Host == "storage.googleapis.com" && path == "/storage/v1/b" && query.Get("enableObjectRetention") == "false":
		target.Kind, target.Project = "backup", query.Get("project")
		if body["lifecycle"] != nil {
			target.Kind = "dr-backup"
		}
	case r.Method == http.MethodPut && r.URL.Host == "storage.googleapis.com" && strings.HasPrefix(path, "/storage/v1/b/") && strings.HasSuffix(path, "/iam"):
		target.Kind, target.Bucket = "backup-iam", strings.TrimSuffix(strings.TrimPrefix(path, "/storage/v1/b/"), "/iam")
		// The DR bucket's writer is the transfer identity, which also holds
		// the legacy bucket reader role (alongside any viewers).
		members := map[string][]any{}
		bindings, _ := body["bindings"].([]any)
		for _, binding := range bindings {
			b, _ := binding.(map[string]any)
			role, _ := b["role"].(string)
			members[role], _ = b["members"].([]any)
		}
		if writers := members["roles/storage.objectUser"]; len(writers) == 1 && slices.Contains(members["roles/storage.legacyBucketReader"], writers[0]) {
			target.Kind = "dr-backup-iam"
		}
	case r.Method == http.MethodPost && r.URL.Host == "iam.googleapis.com" && strings.HasPrefix(r.URL.Path, "/v2/policies/") && strings.HasSuffix(r.URL.Path, "/denypolicies"):
		target.Kind, target.Parent, target.PolicyID = "backup-deny", strings.TrimPrefix(r.URL.Path, "/v2/"), query.Get("policyId")
		if strings.HasSuffix(target.PolicyID, "-backup-dr") {
			target.Kind = "dr-backup-deny"
		}
	default:
		return 400, compositeGoogleError(400, "unreviewed backup storage request"), true
	}
	target.Account = e.emulationAccount()
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return 400, compositeGoogleError(400, "invalid backup storage body"), true
	}
	target.Body = compact.Bytes()
	encoded, _ := json.Marshal(target)
	return e.runInsertProgram(r, backupStorageInsertProgram, encoded, "backup storage "+target.Kind+" --account="+target.Account+" --project="+target.Project)
}

var (
	escrowRolePath    = regexp.MustCompile(`^/v1/projects/([a-z0-9-]+)/roles$`)
	escrowSecretsPath = regexp.MustCompile(`^/v1/projects/([a-z0-9-]+)/secrets$`)
	escrowPolicyPath  = regexp.MustCompile(`^/v1/(projects/([a-z0-9-]+)/secrets/([A-Za-z0-9_-]+)):setIamPolicy$`)
)

// escrowStepKind maps a reviewed secret ID back to its step name
// (ctrldb-<env>-escrow-<key>, ctrldb-<env>-mongodb-ca, ctrldb-<env>-app-<name>).
func escrowStepKind(secretID string) string {
	switch {
	case strings.Contains(secretID, "-escrow-"):
		return "escrow-" + secretID[strings.LastIndex(secretID, "-escrow-")+len("-escrow-"):]
	case strings.HasSuffix(secretID, "-mongodb-ca"):
		return "access-ca"
	case strings.Contains(secretID, "-app-"):
		return "access-" + secretID[strings.LastIndex(secretID, "-app-")+len("-app-"):]
	}
	return ""
}

// escrowInsert serves one escrow or application-access mutation from the
// fixture's legacy program, rebuilding the closed target from the request
// (canonical reviewed body; kind from the secret ID). The legacy program
// never sent a request ID, so the target gets a fixed placeholder.
func (e *gcloudEmulation) escrowInsert(r *http.Request) (int, any, bool) {
	if r.Method != http.MethodPost {
		return 0, nil, false
	}
	path := r.URL.EscapedPath()
	target := sdkEscrowTarget{RequestID: "00000000-0000-4000-8000-000000000000"}
	switch {
	case r.URL.Host == "iam.googleapis.com" && escrowRolePath.MatchString(path):
		var body provision.HostReadRoleBody
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			return 400, compositeGoogleError(400, "invalid role"), true
		}
		target.Kind, target.Project = "escrow-writer", escrowRolePath.FindStringSubmatch(path)[1]
		target.Body, _ = json.Marshal(body)
		if kind := hostAccessRoleKind(body.RoleID); kind != "" {
			host := sdkHostAccessTarget{Account: e.emulationAccount(), Project: target.Project, Kind: kind, RequestID: target.RequestID, Body: target.Body}
			encoded, _ := json.Marshal(host)
			return e.runInsertProgram(r, hostAccessInsertProgram, encoded, "host access "+kind+" --account="+host.Account+" --project="+host.Project)
		}
	case r.URL.Host == "secretmanager.googleapis.com" && escrowSecretsPath.MatchString(path):
		var body provision.EscrowSecretBody
		if json.NewDecoder(r.Body).Decode(&body.Secret) != nil {
			return 400, compositeGoogleError(400, "invalid secret"), true
		}
		body.SecretID = r.URL.Query().Get("secretId")
		target.Kind, target.Project = escrowStepKind(body.SecretID), escrowSecretsPath.FindStringSubmatch(path)[1]
		target.Body, _ = json.Marshal(body)
	case r.URL.Host == "secretmanager.googleapis.com" && escrowPolicyPath.MatchString(path):
		m := escrowPolicyPath.FindStringSubmatch(path)
		var request struct {
			Policy     json.RawMessage `json:"policy"`
			UpdateMask string          `json:"updateMask"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.UpdateMask != "bindings,etag" {
			return 400, compositeGoogleError(400, "invalid secret policy"), true
		}
		policy, err := iamParsePolicy(request.Policy)
		if err != nil {
			return 400, compositeGoogleError(400, "invalid secret policy"), true
		}
		target.Kind, target.Project, target.Secret = escrowStepKind(m[3])+"-binding", m[2], m[1]
		target.Body, _ = iamRenderPolicyDocument(policy)
	default:
		return 0, nil, false
	}
	target.Account = e.emulationAccount()
	encoded, _ := json.Marshal(target)
	return e.runInsertProgram(r, escrowInsertProgram, encoded, "escrow "+target.Kind+" --account="+target.Account+" --project="+target.Project)
}

// hostAccessRoleKind names the host access step a reviewed role ID belongs to.
func hostAccessRoleKind(roleID string) string {
	switch {
	case strings.HasPrefix(roleID, "ctrldbHostRead_"):
		return "host-read-role"
	case strings.HasPrefix(roleID, "ctrldbHostMetrics_"):
		return "host-metrics-role"
	}
	return ""
}

var hostAccessPolicyPath = regexp.MustCompile(`^/v1/projects/([a-z0-9-]+):setIamPolicy$`)

// hostAccessBinding serves the project policy write that carries a host read
// or metrics binding from the fixture's legacy program. The closed target is
// rebuilt from the request: the added binding is the host role's binding
// (metrics when present, since it follows the read grant), and the prior
// policy is the written policy without it, under the same etag.
func (e *gcloudEmulation) hostAccessBinding(r *http.Request) (int, any, bool) {
	m := hostAccessPolicyPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "cloudresourcemanager.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var request struct {
		Policy     json.RawMessage `json:"policy"`
		UpdateMask string          `json:"updateMask"`
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil || request.UpdateMask != "bindings,etag,version" {
		return 400, compositeGoogleError(400, "invalid project policy write"), true
	}
	var wire struct {
		Bindings []json.RawMessage `json:"bindings"`
		Etag     string            `json:"etag"`
		Version  int               `json:"version"`
	}
	policy, err := iamParsePolicy(request.Policy)
	if err != nil || json.Unmarshal(request.Policy, &wire) != nil {
		return 400, compositeGoogleError(400, "invalid project policy"), true
	}
	target := sdkHostAccessTarget{Account: e.emulationAccount(), Project: m[1], RequestID: "00000000-0000-4000-8000-000000000000"}
	target.Body, _ = iamRenderPolicyDocument(policy)
	added := -1
	for _, kind := range []struct{ marker, name string }{{"/roles/ctrldbHostMetrics_", "host-metrics-binding"}, {"/roles/ctrldbHostRead_", "host-read-binding"}} {
		for i, raw := range wire.Bindings {
			var b struct {
				Role string `json:"role"`
			}
			if json.Unmarshal(raw, &b) == nil && strings.Contains(b.Role, kind.marker) && added < 0 {
				added, target.Kind = i, kind.name
			}
		}
	}
	if added < 0 {
		return 400, compositeGoogleError(400, "no host binding"), true
	}
	if target.Kind == "host-metrics-binding" {
		var b provision.HostMetricsBindingBody
		_ = json.Unmarshal(wire.Bindings[added], &b)
		target.Binding, _ = json.Marshal(b)
	} else {
		var b provision.HostReadBindingBody
		_ = json.Unmarshal(wire.Bindings[added], &b)
		target.Binding, _ = json.Marshal(b)
	}
	prior := map[string]any{"etag": wire.Etag, "version": wire.Version, "bindings": append(append([]json.RawMessage{}, wire.Bindings[:added]...), wire.Bindings[added+1:]...)}
	target.PriorPolicy, _ = json.Marshal(prior)
	encoded, _ := json.Marshal(target)
	return e.runInsertProgram(r, hostAccessInsertProgram, encoded, "host access "+target.Kind+" --account="+target.Account+" --project="+target.Project)
}

var monitoringInsertPath = regexp.MustCompile(`^/v3/projects/([a-z0-9-]+)/(notificationChannels|metricDescriptors|alertPolicies)$`)

// monitoringInsert serves a reviewed channel, host metric descriptor or alert
// policy create from the fixture's legacy program. A descriptor is restored
// to its exact reviewed create body; channels and policies pass as sent.
func (e *gcloudEmulation) monitoringInsert(r *http.Request) (int, any, bool) {
	m := monitoringInsertPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "monitoring.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var raw json.RawMessage
	if json.NewDecoder(r.Body).Decode(&raw) != nil {
		return 400, compositeGoogleError(400, "invalid monitoring body"), true
	}
	kind := map[string]string{"notificationChannels": "alert-channel", "metricDescriptors": "metric-descriptor", "alertPolicies": "alert-policy"}[m[2]]
	var body bytes.Buffer
	if json.Compact(&body, raw) != nil {
		return 400, compositeGoogleError(400, "invalid monitoring body"), true
	}
	if kind == "metric-descriptor" {
		var sent any
		_ = json.Unmarshal(raw, &sent)
		body.Reset()
		for _, d := range hostoperation.MetricDescriptors() {
			var reviewed any
			if json.Unmarshal(metricDescriptorBody(d), &reviewed) == nil && reflect.DeepEqual(reviewed, sent) {
				body.Write(metricDescriptorBody(d))
			}
		}
		if body.Len() == 0 {
			return 400, compositeGoogleError(400, "unreviewed metric descriptor"), true
		}
	}
	account := e.emulationAccount()
	target, _ := json.Marshal(sdkMonitoringInsertTarget{Account: account, Project: m[1], Kind: kind, RequestID: "00000000-0000-4000-8000-000000000000", Body: body.Bytes()})
	return e.runInsertProgram(r, monitoringInsertProgram, target, "monitoring "+kind+" --account="+account+" --project="+m[1])
}

var monitoringReadPath = regexp.MustCompile(`^/v3/projects/([a-z0-9-]+)/(notificationChannels|alertPolicies|metricDescriptors|timeSeries)$`)

// monitoringRead serves one Monitoring list from the fixture's legacy read
// program (called with the closed target it used) as a single API page.
func (e *gcloudEmulation) monitoringRead(r *http.Request, project, collection, number, environment, vm string) (int, any) {
	account := e.emulationAccount()
	var program string
	var target any
	switch collection {
	case "notificationChannels":
		program, target = sdkMonitoringChannelsProgram, monitoringChannelsTarget{Account: account, Project: project, ProjectNumber: number}
	case "alertPolicies":
		if r.URL.Query().Get("filter") != `user_labels.managed_by = "ctrldb" AND user_labels.environment = "`+environment+`"` {
			return 400, compositeGoogleError(400, "unreviewed policy filter")
		}
		program, target = sdkMonitoringPoliciesProgram, monitoringPoliciesTarget{Account: account, Project: project, ProjectNumber: number, Environment: environment}
	default:
		program, target = sdkMonitoringPublishedProgram, monitoringPublishedTarget{Account: account, Project: project, ProjectNumber: number, VM: vm}
	}
	encoded, _ := json.Marshal(target)
	out, ok, err := e.runFixtureProgram(r, program, encoded)
	var reply struct {
		Channels    []json.RawMessage `json:"channels"`
		Policies    []json.RawMessage `json:"policies"`
		Descriptors []map[string]any  `json:"descriptors"`
		Heartbeat   *string           `json:"heartbeat"`
	}
	if !ok || err != nil || json.Unmarshal(out, &reply) != nil {
		return 503, compositeGoogleError(503, "fixture provider failure")
	}
	switch collection {
	case "notificationChannels":
		return 200, map[string]any{"notificationChannels": reply.Channels}
	case "alertPolicies":
		return 200, map[string]any{"alertPolicies": reply.Policies}
	case "metricDescriptors":
		for _, d := range reply.Descriptors {
			kind, _ := d["type"].(string)
			d["name"] = "projects/" + project + "/metricDescriptors/" + kind
		}
		return 200, map[string]any{"metricDescriptors": reply.Descriptors}
	}
	if reply.Heartbeat == nil {
		return 200, map[string]any{}
	}
	return 200, map[string]any{"timeSeries": []any{map[string]any{"points": []any{map[string]any{"interval": map[string]any{"endTime": *reply.Heartbeat}}}}}}
}

var (
	drTransferJobPath    = regexp.MustCompile(`^/v1/(transferJobs/ctrldb-[a-z0-9-]+-dr-[0-9a-f]{12})$`)
	drTransferPolicyPath = regexp.MustCompile(`^/v1/projects/([a-z0-9-]+)/serviceAccounts/([0-9]+):(getIamPolicy|setIamPolicy)$`)
)

// drTransferRoute reports whether r may be one of the DR transfer requests
// (decided before any body is read).
func drTransferRoute(r *http.Request) bool {
	path := r.URL.EscapedPath()
	switch r.URL.Host {
	case "storagetransfer.googleapis.com":
		return r.Method == http.MethodGet && (strings.HasPrefix(path, "/v1/googleServiceAccounts/") || drTransferJobPath.MatchString(path)) || r.Method == http.MethodPost && path == "/v1/transferJobs"
	case "iam.googleapis.com":
		return r.Method == http.MethodPost && drTransferPolicyPath.MatchString(path)
	}
	return false
}

// drTransfer serves the DR transfer agent, job and transfer-identity policy
// reads and the delegation and job writes from the fixture's legacy programs,
// called with the closed targets they took.
func (e *gcloudEmulation) drTransfer(r *http.Request, project, number, transferID string) (int, any, bool) {
	account := e.emulationAccount()
	path := r.URL.EscapedPath()
	read := func(target drTransferReadTarget, key string) (int, any, bool) {
		encoded, _ := json.Marshal(target)
		out, ok, err := e.runFixtureProgram(r, sdkStorageTransferReadProgram, encoded)
		var reply map[string]json.RawMessage
		if !ok || err != nil || json.Unmarshal(out, &reply) != nil {
			return 503, compositeGoogleError(503, "fixture provider failure"), true
		}
		if string(reply[key]) == "null" {
			return 404, compositeGoogleError(404, "not found"), true
		}
		return 200, reply[key], true
	}
	write := func(target drTransferWriteTarget) (int, any, bool) {
		raw, err := io.ReadAll(r.Body)
		var body bytes.Buffer
		if err != nil || json.Compact(&body, raw) != nil {
			return 400, compositeGoogleError(400, "invalid DR write"), true
		}
		if target.Kind == "job" {
			// Restore the reviewed create body exactly as it was rendered.
			var job drTransferJob
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&job) != nil {
				return 400, compositeGoogleError(400, "unreviewed DR job"), true
			}
			canonical, _ := json.Marshal(job)
			body.Reset()
			body.Write(canonical)
		}
		target.Account, target.Project, target.RequestID, target.Body = account, project, "00000000-0000-4000-8000-000000000000", body.Bytes()
		encoded, _ := json.Marshal(target)
		return e.runInsertProgram(r, storageTransferWriteProgram, encoded, "transfer "+target.Kind+" --account="+account+" --project="+project)
	}
	base := drTransferReadTarget{Account: account, Project: project, ProjectNumber: number}
	switch {
	case r.Method == http.MethodGet && path == "/v1/googleServiceAccounts/"+project:
		base.Kind = "agent"
		return read(base, "agent")
	case r.Method == http.MethodGet && drTransferJobPath.MatchString(path) && r.URL.Query().Get("projectId") == project:
		base.Kind, base.Name = "job", drTransferJobPath.FindStringSubmatch(path)[1]
		return read(base, "job")
	case r.Method == http.MethodPost && path == "/v1/transferJobs":
		return write(drTransferWriteTarget{Kind: "job"})
	}
	m := drTransferPolicyPath.FindStringSubmatch(path)
	if m == nil || m[1] != project || m[2] != transferID {
		return 0, nil, false
	}
	if m[3] == "setIamPolicy" {
		return write(drTransferWriteTarget{Kind: "delegation", Name: transferID})
	}
	if r.URL.Query().Get("options.requestedPolicyVersion") != "3" {
		return 400, compositeGoogleError(400, "unreviewed policy read"), true
	}
	base.Kind, base.Name = "identity-policy", transferID
	return read(base, "policy")
}

// restoreObjectRead serves an exact-generation restore object read from the
// fixture's restore program: the metadata request runs the program once with
// the closed target it was scripted for (found by bucket, name and
// generation); the media request returns that reply's content.
func (e *gcloudEmulation) restoreObjectRead(r *http.Request, replies map[string]json.RawMessage) (int, any, bool) {
	bucket, name, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/storage/v1/b/"), "/o/")
	if !ok {
		return 0, nil, false
	}
	generation := r.URL.Query().Get("generation")
	var found *restoreStorageReply
	for _, raw := range replies {
		var reply restoreStorageReply
		if json.Unmarshal(raw, &reply) == nil && reply.Schema == "RestoreStorageV1" && reply.Kind == "object" && reply.Bucket == bucket && reply.Name == name && reply.Generation == generation {
			found = &reply
			break
		}
	}
	if found == nil {
		return 0, nil, false
	}
	if r.URL.Query().Get("alt") == "media" {
		data, err := base64.StdEncoding.DecodeString(found.Content)
		if err != nil {
			return 500, compositeGoogleError(500, "fixture content"), true
		}
		return 200, compositeMedia{data: data, generation: generation}, true
	}
	encoded, _ := json.Marshal(found.restoreStorageTarget)
	out, ok, err := e.runFixtureProgram(r, sdkRestoreStorageProgram, encoded)
	var reply restoreStorageReply
	if !ok || err != nil || json.Unmarshal(out, &reply) != nil || reply.Object == nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	return 200, reply.Object, true
}

// fixtureState reads the storage factory state the fixture's legacy programs
// share, when the test installed them (see readStorageFactoryState). An
// unreadable installed state fails the test instead of leaving a request
// untranslated.
func (e *gcloudEmulation) fixtureState() (storageFactorySDKState, bool) {
	path, err := os.ReadFile(filepath.Join(e.config, "storage-factory-state"))
	if err != nil {
		return storageFactorySDKState{}, false
	}
	state, err := readStorageFactoryState(string(path))
	if err != nil {
		e.mu.Lock()
		e.unhandled = append(e.unhandled, "fixture state unreadable: "+err.Error())
		e.mu.Unlock()
		return state, false
	}
	return state, true
}

// storageInventoryRead serves the official-client reads behind the growth
// recovery listing and the retention inventory from the fixture's legacy
// programs. The reply scripted for the bucket (and prefix) is found first;
// the first listing request runs the program once with that closed target
// (so read counts keep their meaning) and the other requests are rebuilt from
// the same reply as the provider documents they summarize.
func (e *gcloudEmulation) storageInventoryRead(r *http.Request, replies map[string]json.RawMessage) (int, any, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/storage/v1/b/")
	if !ok {
		return 0, nil, false
	}
	bucket, objectsPath := rest, false
	if b, tail, cut := strings.Cut(rest, "/"); cut {
		if tail != "o" {
			return 0, nil, false
		}
		bucket, objectsPath = b, true
	}
	q := r.URL.Query()
	growth := q.Get("fields") == growthBucketFields || q.Get("fields") == growthObjectFields
	if !growth && q.Get("fields") != "" {
		return 0, nil, false
	}
	var growthReply growthStorageSnapshot
	var retentionReply retentionStorage
	found := false
	for _, raw := range replies {
		// Decode each candidate into a fresh value: an omitted field (such as
		// requireSoftDeleted) must not keep a value from another reply.
		var g growthStorageSnapshot
		var rr retentionStorage
		if growth && json.Unmarshal(raw, &g) == nil && g.Schema == "GrowthRecoveryStorageV1" && g.Bucket == bucket && (!objectsPath || g.Prefix == q.Get("prefix")) {
			growthReply, found = g, true
			break
		}
		if !growth && json.Unmarshal(raw, &rr) == nil && rr.Schema == "RetentionStorageV1" && rr.Bucket == bucket {
			retentionReply, found = rr, true
			break
		}
	}
	if !found {
		return 0, nil, false
	}
	run := func(program string, target any, out any) bool {
		encoded, _ := json.Marshal(target)
		raw, ok, err := e.runFixtureProgram(r, program, encoded)
		return ok && err == nil && json.Unmarshal(raw, out) == nil
	}
	if growth {
		b := growthReply.BucketState
		if !objectsPath {
			return 200, map[string]any{"name": b.Name, "projectNumber": b.ProjectNumber, "generation": b.Generation, "metageneration": b.Metageneration, "timeCreated": b.CreatedAt}, true
		}
		if q.Get("versions") != "false" || q.Get("softDeleted") != "false" || q.Get("maxResults") != "1000" {
			return 400, compositeGoogleError(400, "unreviewed growth listing"), true
		}
		var reply growthStorageSnapshot
		if !run(sdkGrowthStorageProgram, growthReply.growthStorageTarget, &reply) {
			return 503, compositeGoogleError(503, "fixture provider failure"), true
		}
		items := []any{}
		for _, o := range reply.Objects {
			items = append(items, map[string]any{"bucket": o.Bucket, "name": o.Name, "size": o.Size, "crc32c": o.CRC32C, "generation": o.Generation, "timeCreated": o.TimeCreated.Format(time.RFC3339Nano)})
		}
		return 200, map[string]any{"items": items}, true
	}
	b := retentionReply.BucketState
	if !objectsPath {
		raw := map[string]any{"name": b.Name, "generation": b.Generation, "projectNumber": b.ProjectNumber, "metageneration": b.Metageneration, "timeCreated": b.CreatedAt, "location": strings.ToUpper(b.Location), "storageClass": b.StorageClass, "versioning": map[string]any{"enabled": b.Versioning}, "softDeletePolicy": map[string]any{"retentionDurationSeconds": b.SoftDeleteSeconds}}
		if b.RetentionPolicy != (retentionBucketPolicy{}) {
			raw["retentionPolicy"] = b.RetentionPolicy
		}
		if b.ObjectRetentionEnabled {
			raw["objectRetention"] = map[string]any{"mode": "Enabled"}
		}
		return 200, raw, true
	}
	soft := q.Get("softDeleted") == "true"
	reply := retentionReply
	if !soft {
		// The live and noncurrent listing is the counted program read.
		if !run(sdkRetentionStorageProgram, retentionReply.retentionStorageTarget, &reply) {
			return 503, compositeGoogleError(503, "fixture provider failure"), true
		}
	}
	items := []any{}
	for _, o := range reply.Objects {
		if (o.SoftDeleteTime != "") != soft {
			continue
		}
		item := map[string]any{"bucket": bucket, "name": o.Name, "size": o.Size, "crc32c": o.CRC32C, "generation": o.Generation, "metageneration": o.Metageneration, "timeCreated": o.TimeCreated, "storageClass": o.StorageClass, "temporaryHold": o.TemporaryHold, "eventBasedHold": o.EventBasedHold}
		for key, value := range map[string]string{"timeDeleted": o.TimeDeleted, "softDeleteTime": o.SoftDeleteTime, "hardDeleteTime": o.HardDeleteTime, "retentionExpirationTime": o.RetentionExpirationTime} {
			if value != "" {
				item[key] = value
			}
		}
		if o.Retention != (retentionObjectPolicy{}) {
			item["retention"] = o.Retention
		}
		items = append(items, item)
	}
	return 200, map[string]any{"kind": "storage#objects", "items": items}, true
}

var (
	osloginSignPath     = regexp.MustCompile(`^/v1/projects/([a-z0-9-]+)/locations/([a-z0-9-]+):signSshPublicKey$`)
	osloginInstancePath = regexp.MustCompile(`^projects/([a-z0-9-]+)/zones/([a-z0-9-]+)/instances/([0-9]+)$`)
)

// osloginSign serves one OS Login certificate request from the fixture's
// legacy program, called with the closed target it took. A program failure
// (including its uncertain issuance faults) is a provider failure.
func (e *gcloudEmulation) osloginSign(r *http.Request) (int, any, bool) {
	m := osloginSignPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "oslogin.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	var body struct {
		SSHPublicKey    string `json:"sshPublicKey"`
		ServiceAccount  string `json:"serviceAccount"`
		ComputeInstance string `json:"computeInstance"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil {
		return 400, compositeGoogleError(400, "invalid certificate request"), true
	}
	instance := osloginInstancePath.FindStringSubmatch(body.ComputeInstance)
	if instance == nil || instance[1] != m[1] {
		return 400, compositeGoogleError(400, "invalid certificate instance"), true
	}
	account := e.emulationAccount()
	target, _ := json.Marshal(osloginCertificateTarget{Account: account, Project: m[1], Region: m[2], Zone: instance[2], InstanceID: instance[3], ServiceAccount: body.ServiceAccount, PublicKey: body.SSHPublicKey})
	return e.runInsertProgram(r, osloginCertificateProgram, target, "oslogin sign-ssh-public-key --account="+account+" --project="+m[1])
}

var instancePowerPath = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/zones/([a-z0-9-]+)/instances/([0-9]+)/(stop|start)$`)

// instancePower serves a numeric VM stop or start from the fixture's legacy
// program with the closed target it took.
func (e *gcloudEmulation) instancePower(r *http.Request) (int, any, bool) {
	m := instancePowerPath.FindStringSubmatch(r.URL.EscapedPath())
	if m == nil || r.URL.Host != "compute.googleapis.com" || r.Method != http.MethodPost {
		return 0, nil, false
	}
	account := e.emulationAccount()
	target, _ := json.Marshal(sdkInstancePowerIDTarget{Account: account, Project: m[1], Zone: m[2], InstanceID: m[3], RequestID: r.URL.Query().Get("requestId"), Action: m[4]})
	// A real stop or start takes tens of seconds after the API answers;
	// later compute reads wait that out (live-timings tests only).
	delay := liveStopNanos.Load()
	if m[4] == "start" {
		delay = liveStartNanos.Load()
	}
	defer func() {
		if delay > 0 {
			livePowerUntil.Store(time.Now().Add(time.Duration(delay)).UnixNano())
		}
	}()
	return e.runInsertProgram(r, instancePowerIDProgram, target, "compute instances "+m[4]+" "+m[3]+" --zone="+m[2]+" --account="+account+" --project="+m[1])
}

// bucketNameInventory serves one page of the live or soft-deleted bucket
// listing behind a bucket-name absence check from the fixture's legacy
// program (which observes both listings at once).
func (e *gcloudEmulation) bucketNameInventory(r *http.Request) (int, any, bool) {
	q := r.URL.Query()
	if r.URL.Host != "storage.googleapis.com" || r.Method != http.MethodGet || r.URL.EscapedPath() != "/storage/v1/b" || q.Get("fields") != bucketNameInventoryFields {
		return 0, nil, false
	}
	if q.Get("returnPartialSuccess") != "false" || q.Get("maxResults") != "100" || q.Get("prefix") == "" {
		return 400, compositeGoogleError(400, "unreviewed bucket listing"), true
	}
	// The fixture echoes the target; the project number is not read here so
	// scripted identity sequences keep their meaning.
	target, _ := json.Marshal(bucketNameInventoryTarget{Account: e.emulationAccount(), Project: q.Get("project"), ProjectNumber: "0", Name: q.Get("prefix")})
	out, ok, err := e.runFixtureProgram(r, sdkBucketNameInventoryProgram, target)
	var reply struct {
		Schema      string `json:"schema"`
		Live        []any  `json:"live"`
		SoftDeleted []any  `json:"softDeleted"`
	}
	if !ok || err != nil || json.Unmarshal(out, &reply) != nil || reply.Schema != "BucketNameInventoryV1" || reply.Live == nil || reply.SoftDeleted == nil {
		return 503, compositeGoogleError(503, "fixture provider failure"), true
	}
	items := reply.Live
	if q.Get("softDeleted") == "true" {
		items = reply.SoftDeleted
	}
	if len(items) == 0 {
		return 200, map[string]any{}, true
	}
	return 200, map[string]any{"items": items}, true
}
