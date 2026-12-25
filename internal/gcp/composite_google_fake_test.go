// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// compositeGoogleFake is an in-process Google API provider for composite
// workflow tests that run through the production ADC boundary. It serves the
// same synthetic provider state file as the storage-factory SDK fixture, under
// the same lock, so operations that are still SDK-backed and operations that
// already use official Go clients observe one consistent provider.
//
// It never falls back: a request without a handler is recorded and answered
// with HTTP 501, which production adapters treat as a provider failure.
type compositeGoogleFake struct {
	t       *testing.T
	path    string
	account string
	project string
	number  string
	guardID string

	mu        sync.Mutex
	handlers  []compositeGoogleRoute
	unhandled []string
	calls     map[string]int
	queries   []string
	// bootstrap holds the uploaded first-boot executables by bucket/name.
	bootstrap map[string]bootstrapObjectObservation
}

// compositeFakes finds a composite's fake from its provider state path, so
// scenario checks can confirm which provider requests production sent.
var compositeFakes sync.Map

// compositeRequested reports whether production sent method+path (a
// regular expression over host+path) with a query satisfying accept.
func compositeRequested(path, method, pattern string, accept func(query string) bool) bool {
	value, ok := compositeFakes.Load(path)
	if !ok {
		return false
	}
	f := value.(*compositeGoogleFake)
	re := regexp.MustCompile("^" + pattern + "$")
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, q := range f.queries {
		request, query, _ := strings.Cut(q, "?")
		m, target, _ := strings.Cut(request, " ")
		if m == method && re.MatchString(target) && accept(query) {
			return true
		}
	}
	return false
}

// compositeRequestCount counts the requests production sent for method+path
// (a regular expression over host+path).
func compositeRequestCount(path, method, pattern string) int {
	value, ok := compositeFakes.Load(path)
	if !ok {
		return 0
	}
	f := value.(*compositeGoogleFake)
	re := regexp.MustCompile("^" + pattern + "$")
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, q := range f.queries {
		request, _, _ := strings.Cut(q, "?")
		m, target, _ := strings.Cut(request, " ")
		if m == method && re.MatchString(target) {
			count++
		}
	}
	return count
}

type compositeGoogleRoute struct {
	method string
	host   *regexp.Regexp
	path   *regexp.Regexp
	serve  func(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (status int, body any, persist bool)
}

func newCompositeGoogleFake(t *testing.T, path, account, project, number string) *compositeGoogleFake {
	t.Helper()
	return &compositeGoogleFake{t: t, path: path, account: account, project: project, number: number, calls: map[string]int{}}
}

func (f *compositeGoogleFake) route(method, host, pattern string, serve func(*compositeGoogleFake, *http.Request, []string, *storageFactorySDKState) (int, any, bool)) {
	// host is a pattern too, for location-specific endpoints.
	f.handlers = append(f.handlers, compositeGoogleRoute{method, regexp.MustCompile("^" + strings.ReplaceAll(host, ".", `\.`) + "$"), regexp.MustCompile("^" + pattern + "$"), serve})
}

// reader returns an identity reader whose only network is this fake.
func (f *compositeGoogleFake) reader(t *testing.T) *googleIdentityReader {
	t.Helper()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "")
	filename := filepath.Join(t.TempDir(), "adc.json")
	adc := strings.Replace(identityADCFixture, `"example-project"`, `"`+f.project+`"`, 1)
	if err := os.WriteFile(filename, []byte(adc), 0600); err != nil {
		t.Fatal(err)
	}
	return &googleIdentityReader{filename: filename, base: f, closeIdle: func() {}}
}

func compositeJSON(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	if s, ok := body.(string); ok {
		raw = []byte(s)
	}
	if r, ok := body.(json.RawMessage); ok {
		raw = r
	}
	// Google APIs answer the clients' prettyPrint=false with compact JSON;
	// fixture files are indented. Malformed bodies pass through unchanged.
	var compact bytes.Buffer
	if json.Compact(&compact, raw) == nil {
		raw = compact.Bytes()
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}, "Content-Length": []string{strconv.Itoa(len(raw))}}, ContentLength: int64(len(raw)), Body: io.NopCloser(strings.NewReader(string(raw)))}
}

func compositeGoogleError(status int, reason string) map[string]any {
	return map[string]any{"error": map[string]any{"code": status, "message": reason, "status": http.StatusText(status)}}
}

// compositeMedia is an object download: raw bytes plus the generation
// header Cloud Storage sends with media.
type compositeMedia struct {
	data       []byte
	generation string
}

// compositeRequestHook observes each composite-fake request before it is
// answered (as emulationRequestHook does for the gcloud emulation).
var compositeRequestHook func(*http.Request)

func (f *compositeGoogleFake) RoundTrip(r *http.Request) (*http.Response, error) {
	if hook := compositeRequestHook; hook != nil {
		hook(r)
	}
	// Latency tests delay every official-client request like the live
	// provider; production sends no provider call through a process. Live
	// identity checks (userinfo) took about a sixth of other calls (attempt 96:
	// 0.25 s against 1.0-2.2 s), so they get a sixth of the delay.
	if latency := providerLatency(); latency > 0 && r.URL.Host != "oauth2.googleapis.com" {
		if r.URL.Host == "www.googleapis.com" {
			latency /= 6
		}
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(latency):
		}
		// Fixture programs that answer this request must not delay it again.
		r = r.WithContext(context.WithValue(r.Context(), providerLatencyApplied{}, true))
		liveCountRequest(r)
	}
	respond := func(status int, body any) (*http.Response, error) {
		if media, ok := body.(compositeMedia); ok {
			response := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/octet-stream"}, "Content-Length": []string{strconv.Itoa(len(media.data))}, "X-Goog-Generation": []string{media.generation}}, ContentLength: int64(len(media.data)), Body: io.NopCloser(strings.NewReader(string(media.data))), Request: r}
			return response, nil
		}
		response := compositeJSON(status, body)
		response.Request = r
		return response, nil
	}
	// The handshake is fixed: token refresh, verified user, project identity.
	switch r.URL.Host {
	case "oauth2.googleapis.com":
		if r.Method == http.MethodPost && r.URL.Path == "/token" {
			return respond(200, `{"access_token":"fictional-access","token_type":"Bearer","expires_in":3600}`)
		}
	case "www.googleapis.com":
		if r.URL.Path == "/oauth2/v2/userinfo" && r.Header.Get("X-Goog-User-Project") == "" {
			return respond(200, map[string]any{"email": f.account, "verified_email": true})
		}
	}
	if r.Header.Get("Authorization") != "Bearer fictional-access" {
		return respond(401, compositeGoogleError(401, "missing credentials"))
	}
	if status, body, ok := f.bootstrapRoute(r); ok {
		return respond(status, body)
	}
	if r.URL.Host == "cloudresourcemanager.googleapis.com" && r.Method == http.MethodGet && r.URL.Path == "/v1/projects/"+f.project {
		return respond(200, map[string]any{"projectId": f.project, "projectNumber": f.number, "lifecycleState": "ACTIVE"})
	}
	// Object uploads run the SDK fixture's own insert program on the same
	// state (it takes the state lock itself), exactly as the legacy upload did.
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/storage/v1/b/") {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		f.mu.Lock()
		f.calls[r.Method+" "+r.URL.Host+"/upload/storage/v1/b/{bucket}/o"]++
		f.mu.Unlock()
		return respond((&gcloudEmulation{t: f.t, config: state.SDK}).objectUpload(r))
	}
	// Protected backup storage mutations run the SDK fixture's own program;
	// the DR tag value is the one the fixture created for backup-tag-dr.
	if backupStorageRoute(r) {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		var dr struct {
			Response struct {
				Name string `json:"name"`
			} `json:"response"`
		}
		_ = json.Unmarshal(state.Backup["backup-tag-dr"], &dr)
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).backupStorageInsert(r, dr.Response.Name); ok {
			f.mu.Lock()
			f.calls[r.Method+" "+r.URL.Host+" backup storage"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Escrow and application-access mutations run the SDK fixture's program.
	if r.Method == http.MethodPost && (r.URL.Host == "iam.googleapis.com" && escrowRolePath.MatchString(r.URL.EscapedPath()) || r.URL.Host == "secretmanager.googleapis.com" && (escrowSecretsPath.MatchString(r.URL.EscapedPath()) || escrowPolicyPath.MatchString(r.URL.EscapedPath()))) {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).escrowInsert(r); ok {
			f.mu.Lock()
			f.calls["POST "+r.URL.Host+" escrow"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Host access project policy writes run the SDK fixture's own program.
	if r.Method == http.MethodPost && r.URL.Host == "cloudresourcemanager.googleapis.com" && hostAccessPolicyPath.MatchString(r.URL.EscapedPath()) {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).hostAccessBinding(r); ok {
			f.mu.Lock()
			f.calls["POST cloudresourcemanager.googleapis.com host access"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Control and audit bucket inserts run the SDK fixture's own program.
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodPost && r.URL.Path == "/storage/v1/b" {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).reviewedBucketInsert(r); ok {
			f.mu.Lock()
			f.calls["POST storage.googleapis.com/storage/v1/b"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Service-account creates run the SDK fixture's own insert program.
	if r.URL.Host == "iam.googleapis.com" && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/serviceAccounts") {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).identityInsert(r); ok {
			f.mu.Lock()
			f.calls["POST iam.googleapis.com/serviceAccounts"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && r.URL.Query().Get("generation") == "" && strings.HasPrefix(r.URL.Path, "/storage/v1/b/") {
		state, err := readStorageFactoryState(f.path)
		if err == nil && state.SDK != "" {
			if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).storageInventoryRead(r, state.GrowthReadReplies); ok {
				return respond(status, body)
			}
		}
	}
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && r.URL.Query().Get("generation") != "" && strings.HasPrefix(r.URL.Path, "/storage/v1/b/") && strings.Contains(r.URL.Path, "/o/") {
		state, err := readStorageFactoryState(f.path)
		if err == nil && state.SDK != "" {
			if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).restoreObjectRead(r, state.GrowthReadReplies); ok {
				return respond(status, body)
			}
		}
	}
	if r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost && instancePowerPath.MatchString(r.URL.EscapedPath()) {
		state, err := readStorageFactoryState(f.path)
		if err == nil && state.SDK != "" {
			if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).instancePower(r); ok {
				f.mu.Lock()
				f.calls["POST compute.googleapis.com/instances/"+path.Base(r.URL.Path)]++
				f.mu.Unlock()
				return respond(status, body)
			}
		}
	}
	if r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && r.URL.Path == "/storage/v1/b" && r.URL.Query().Get("fields") == bucketNameInventoryFields {
		state, err := readStorageFactoryState(f.path)
		if err == nil && state.SDK != "" {
			if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).bucketNameInventory(r); ok {
				f.mu.Lock()
				f.calls["GET storage.googleapis.com/storage/v1/b name inventory"]++
				f.mu.Unlock()
				return respond(status, body)
			}
		}
	}
	if r.URL.Host == "oslogin.googleapis.com" && r.Method == http.MethodPost {
		state, err := readStorageFactoryState(f.path)
		if err == nil && state.SDK != "" {
			if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).osloginSign(r); ok {
				f.mu.Lock()
				f.calls["POST oslogin.googleapis.com signSshPublicKey"]++
				f.mu.Unlock()
				return respond(status, body)
			}
		}
	}
	if r.URL.Host == "storagetransfer.googleapis.com" {
		state, err := readStorageFactoryState(f.path)
		if err == nil && state.MaintenanceDRJob != "" {
			if status, body, ok := maintenanceDRCatchUpFake(r, state.MaintenanceDRJob); ok {
				f.mu.Lock()
				f.calls[r.Method+" storagetransfer.googleapis.com DR catch-up"]++
				f.mu.Unlock()
				return respond(status, body)
			}
		}
	}
	if drTransferRoute(r) {
		state, err := readStorageFactoryState(f.path)
		if err == nil && state.SDK != "" && state.Completion != nil {
			if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).drTransfer(r, state.Completion.Project, state.Completion.ProjectNumber, state.Identities["transfer-identity"].UniqueID); ok {
				f.mu.Lock()
				f.calls[r.Method+" "+r.URL.Host+" DR transfer"]++
				f.mu.Unlock()
				return respond(status, body)
			}
		}
	}
	if m := monitoringReadPath.FindStringSubmatch(r.URL.EscapedPath()); m != nil && r.URL.Host == "monitoring.googleapis.com" && r.Method == http.MethodGet {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" || state.Completion == nil {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		f.mu.Lock()
		f.calls["GET monitoring.googleapis.com/"+m[2]]++
		f.mu.Unlock()
		vm := fmt.Sprint(state.Instance["name"]) + ":" + fmt.Sprint(state.Instance["id"])
		return respond((&gcloudEmulation{t: f.t, config: state.SDK}).monitoringRead(r, m[1], m[2], state.Completion.ProjectNumber, state.Completion.Environment, vm))
	}
	if r.URL.Host == "monitoring.googleapis.com" && r.Method == http.MethodPost && monitoringInsertPath.MatchString(r.URL.EscapedPath()) {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).monitoringInsert(r); ok {
			f.mu.Lock()
			f.calls["POST monitoring.googleapis.com/"+r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Disk inserts run the SDK fixture's own insert program on the same state.
	if r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/disks") {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).diskInsert(r); ok {
			f.mu.Lock()
			f.calls["POST compute.googleapis.com/zones/disks"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Router and address inserts run the SDK fixture's own insert programs;
	// the numeric links are mapped back to the reviewed resource names.
	if r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/routers") || strings.HasSuffix(r.URL.Path, "/addresses") || strings.HasSuffix(r.URL.Path, "/instances")) {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		names := map[string]string{}
		resources := []map[string]any{state.Network, state.Subnet, state.RestoreSubnet}
		for _, disk := range state.Disks {
			resources = append(resources, disk)
		}
		for _, resource := range resources {
			if resource != nil {
				if name, _ := resource["name"].(string); name != "" {
					names[fmt.Sprint(resource["id"])] = name
				}
			}
		}
		e := &gcloudEmulation{t: f.t, config: state.SDK}
		status, body, ok := e.routerInsertNamed(r, names)
		if !ok {
			status, body, ok = e.addressInsertNamed(r, names)
		}
		scope := "regions"
		if !ok {
			status, body, ok = e.instanceInsertNamed(r, names)
			scope = "zones"
		}
		if ok {
			f.mu.Lock()
			f.calls["POST compute.googleapis.com/"+scope+"/"+path.Base(r.URL.Path)]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Subnet inserts run the SDK fixture's own insert program on the same state.
	if r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/subnetworks") {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		name, _ := state.Network["name"].(string)
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).subnetInsertNamed(r, name); ok {
			f.mu.Lock()
			f.calls["POST compute.googleapis.com/regions/subnetworks"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Network inserts run the SDK fixture's own insert program on the same state.
	if r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/global/networks") {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).networkInsert(r); ok {
			f.mu.Lock()
			f.calls["POST compute.googleapis.com/global/networks"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Firewall inserts run the SDK fixture's own insert program on the same state.
	if r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/global/firewalls") {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		name, _ := state.Network["name"].(string)
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).firewallInsertNamed(r, name); ok {
			f.mu.Lock()
			f.calls["POST compute.googleapis.com/global/firewalls"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	// Service Usage batch get/enable and operations run the SDK fixture's own
	// programs on the same state (enabled services, events, faults).
	if r.URL.Host == "serviceusage.googleapis.com" && (r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/services")) {
		state, err := readStorageFactoryState(f.path)
		if err != nil || state.SDK == "" {
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		if status, body, ok := (&gcloudEmulation{t: f.t, config: state.SDK}).serviceUsage(r); ok {
			f.mu.Lock()
			f.calls[r.Method+" serviceusage.googleapis.com"]++
			f.mu.Unlock()
			return respond(status, body)
		}
	}
	path := r.URL.Path
	key := r.Method + " " + r.URL.Host + path
	for _, h := range f.handlers {
		if h.method != r.Method || !h.host.MatchString(r.URL.Host) {
			continue
		}
		match := h.path.FindStringSubmatch(path)
		if match == nil {
			continue
		}
		unlock, err := lockStorageFactoryState(f.path)
		if err != nil {
			return respond(503, compositeGoogleError(503, "provider state busy"))
		}
		var state storageFactorySDKState
		raw, err := os.ReadFile(f.path)
		if err != nil || json.Unmarshal(raw, &state) != nil {
			unlock()
			return respond(500, compositeGoogleError(500, "provider state unreadable"))
		}
		status, body, persist := h.serve(f, r, match, &state)
		if _, media := body.(compositeMedia); status == 200 && !media {
			body = compositeProject(body, r.URL.Query().Get("fields"))
		}
		if persist {
			raw, err = json.Marshal(state)
			if err != nil || os.WriteFile(f.path, raw, 0600) != nil {
				unlock()
				return respond(500, compositeGoogleError(500, "provider state unwritable"))
			}
		}
		unlock()
		f.mu.Lock()
		f.calls[key]++
		f.queries = append(f.queries, key+"?"+r.URL.RawQuery)
		f.mu.Unlock()
		if os.Getenv("CTRLDB_COMPOSITE_FAKE_LOG") != "" {
			f.t.Logf("composite fake: %s?%s -> %d", key, r.URL.RawQuery, status)
		}
		return respond(status, body)
	}
	f.mu.Lock()
	f.unhandled = append(f.unhandled, key+"?"+r.URL.RawQuery)
	f.mu.Unlock()
	return respond(501, compositeGoogleError(501, "composite fake has no handler"))
}

// requireHandled fails the test when production sent a request this fake does
// not model, listing each request shape once.
func (f *compositeGoogleFake) requireHandled(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.unhandled) > 0 {
		seen := map[string]bool{}
		var list []string
		for _, u := range f.unhandled {
			if !seen[u] {
				seen[u] = true
				list = append(list, u)
			}
		}
		t.Errorf("composite fake received %d unmodelled request shapes:\n%s", len(list), strings.Join(list, "\n"))
	}
}

// compositeProject applies a partial-response field mask the way Google APIs
// do: only requested fields are returned. Nested masks such as
// items(name,id) are applied recursively, to objects and to arrays of objects.
func compositeProject(body any, mask string) any {
	if mask == "" {
		return body
	}
	var value any
	switch b := body.(type) {
	case string:
		if json.Unmarshal([]byte(b), &value) != nil {
			return body
		}
	default:
		raw, err := json.Marshal(body)
		if err != nil || json.Unmarshal(raw, &value) != nil {
			return body
		}
	}
	return compositeApplyMask(value, compositeParseMask(mask))
}

type compositeMask map[string]compositeMask

func compositeParseMask(mask string) compositeMask {
	out := compositeMask{}
	depth, start := 0, 0
	add := func(part string) {
		part = strings.TrimSpace(part)
		if part == "" {
			return
		}
		name, rest, nested := strings.Cut(part, "(")
		var sub compositeMask
		if nested {
			sub = compositeParseMask(strings.TrimSuffix(rest, ")"))
		}
		// a/b paths select a nested field.
		segments := strings.Split(name, "/")
		node := out
		for i, segment := range segments {
			if i == len(segments)-1 {
				if existing, ok := node[segment]; ok && existing != nil && sub != nil {
					for k, v := range sub {
						existing[k] = v
					}
				} else if !ok || sub == nil {
					node[segment] = sub
				}
				break
			}
			if node[segment] == nil {
				node[segment] = compositeMask{}
			}
			node = node[segment]
		}
	}
	for i, c := range mask {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				add(mask[start:i])
				start = i + 1
			}
		}
	}
	add(mask[start:])
	return out
}

func compositeApplyMask(value any, mask compositeMask) any {
	if mask == nil {
		return value
	}
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		// A "*" segment selects every key of a map, as in items/*(...).
		if sub, ok := mask["*"]; ok {
			for k, field := range v {
				out[k] = compositeApplyMask(field, sub)
			}
			return out
		}
		for k, sub := range mask {
			if field, ok := v[k]; ok {
				out[k] = compositeApplyMask(field, sub)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = compositeApplyMask(v[i], mask)
		}
		return out
	}
	return value
}

// gcsTimestamp spells a fixture storage time as an RFC 3339 UTC timestamp with
// at most six fractional digits, which every storage reader accepts (Cloud
// Storage itself returns milliseconds). Microseconds keep the ordering of
// fixture events that a slowed provider clock places microseconds apart.
func gcsTimestamp(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}

// attachCompositeGoogle selects the production ADC boundary for a composite
// fixture client. Troubleshooter pacing is disabled as in the SDK fixture,
// which strips the quota prelude; pacing has its own tests.
func attachCompositeGoogle(t *testing.T, c *ReadClient, path, account, project string) *compositeGoogleFake {
	t.Helper()
	fake := newCompositeGoogleFake(t, path, account, project, "123456789")
	registerCompositeGoogleRoutes(fake)
	// The deletion guard's identity is fixed when the composite starts; its
	// current content always comes from the shared provider state.
	if raw, err := os.ReadFile(path); err == nil {
		var state storageFactorySDKState
		var guard struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &state) == nil && json.Unmarshal(state.Guard, &guard) == nil {
			fake.guardID = guard.Name[strings.LastIndex(guard.Name, "/")+1:]
		}
	}
	compositeFakes.Store(path, fake)
	t.Cleanup(func() { compositeFakes.Delete(path); fake.requireHandled(t) })
	c.googleIdentity = fake.reader(t)
	saved := sharedTroubleshooterPacer
	sharedTroubleshooterPacer = &troubleshooterPacer{window: troubleshooterWindow, limit: 1 << 20}
	t.Cleanup(func() { sharedTroubleshooterPacer = saved })
	return fake
}

// setProviderLatency delays provider calls for one test and restores the
// previous delay at cleanup.
func setProviderLatency(t *testing.T, d time.Duration) {
	t.Helper()
	saved := providerLatencyNanos.Swap(int64(d))
	t.Cleanup(func() { providerLatencyNanos.Store(saved) })
}

// withIdentityReuse enables production's 30-second identity reuse (decision
// D7) for one test; TestMain disables it for the bracket fixtures.
func withIdentityReuse(t *testing.T) {
	t.Helper()
	saved := identityReuseDisabled.Swap(false)
	t.Cleanup(func() { identityReuseDisabled.Store(saved) })
}

// maintenanceDRCatchUpFake serves a restart's DR catch-up: the enabled job
// with no earlier run, its single run, and that run finished.
func maintenanceDRCatchUpFake(r *http.Request, job string) (int, any, bool) {
	const operation = "transferOperations/transferJobs-maintenance-catch-up"
	path := r.URL.EscapedPath()
	switch {
	case r.Method == http.MethodGet && path == "/v1/"+job:
		return 200, map[string]any{"name": job, "status": "ENABLED"}, true
	case r.Method == http.MethodPost && path == "/v1/"+job+":run":
		return 200, map[string]any{"name": operation}, true
	case r.Method == http.MethodGet && path == "/v1/"+operation:
		return 200, map[string]any{"name": operation, "done": true, "metadata": map[string]any{"status": "SUCCESS", "transferJobName": job, "counters": map[string]any{}}}, true
	}
	return 0, nil, false
}
