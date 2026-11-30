// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

const (
	wipeGoAccount = "ctrldb-test-wipe@example-project.iam.gserviceaccount.com"
	wipeGoNumber  = "123456789012"
	wipeGoToken   = "ya29.fictional-wipe-metadata-access"
)

// wipeMetadataFake is the Cloud Run metadata server: the attached account,
// its project and a token, behind the required flavor header.
type wipeMetadataFake struct {
	mu                     sync.Mutex
	project, number, email string
	token                  string
	calls                  map[string]int
}

func newWipeMetadataFake() *wipeMetadataFake {
	token, _ := json.Marshal(map[string]any{"access_token": wipeGoToken, "expires_in": 3599, "token_type": "Bearer"})
	return &wipeMetadataFake{project: runTestProject, number: wipeGoNumber, email: wipeGoAccount, token: string(token), calls: map[string]int{}}
}

func (f *wipeMetadataFake) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.Method != http.MethodGet || req.URL.Scheme != "http" || req.URL.Host != "169.254.169.254" || req.Header.Get("Metadata-Flavor") != "Google" || req.Header.Get("Authorization") != "" {
		return nil, errors.New("unbound metadata request")
	}
	key := strings.TrimPrefix(req.URL.Path, "/computeMetadata/v1/")
	f.calls[key]++
	body := ""
	switch key {
	case "project/project-id":
		body = f.project
	case "project/numeric-project-id":
		body = f.number
	case "instance/service-accounts/default/email":
		body = f.email
	case "instance/service-accounts/default/token":
		body = f.token
	default:
		return nil, errors.New("unexpected metadata key " + key)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Metadata-Flavor": {"Google"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func wipeGoClient(t *testing.T, cloud http.RoundTripper, meta *wipeMetadataFake) *RunClient {
	t.Helper()
	client, err := NewRunClient(RunClientOptions{GoogleMetadataIdentity: true, Account: wipeGoAccount, Project: runTestProject, CommandTimeout: 30 * time.Second, Clock: runTestClock})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := client.googleIdentity.base.(googleMetadataQuotaHTTP); !ok {
		t.Fatal("metadata reader does not strip the quota project")
	}
	client.googleIdentity.base = googleMetadataQuotaHTTP{base: cloud}
	client.googleIdentity.metadata.base = meta
	return client
}

func wipeCloudResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

// wipeComputeFake serves the six listings. Pages are keyed by path, then by
// page token; the empty token is the first page.
type wipeComputeFake struct {
	t     *testing.T
	pages map[string]map[string]string
	calls int
}

func (f *wipeComputeFake) RoundTrip(req *http.Request) (*http.Response, error) {
	f.calls++
	if req.Header.Get("Authorization") != "Bearer "+wipeGoToken || req.Header.Values("X-Goog-User-Project") != nil || req.Method != http.MethodGet || req.URL.Host != "compute.googleapis.com" {
		f.t.Errorf("unbound compute request %s %s", req.Method, req.URL)
		return nil, errors.New("unbound")
	}
	byToken, ok := f.pages[req.URL.Path]
	if !ok {
		f.t.Errorf("unexpected compute path %s", req.URL.Path)
		return nil, errors.New("unbound")
	}
	if projection, wipe := googleWipeProjections[strings.TrimPrefix(strings.TrimPrefix(req.URL.Path, "/compute/v1/projects/"+runTestProject+"/aggregated/"), "/compute/v1/projects/"+runTestProject+"/global/")]; wipe && req.URL.Query().Get("fields") != projection {
		f.t.Errorf("wrong projection %s", req.URL.Query().Get("fields"))
	}
	body, ok := byToken[req.URL.Query().Get("pageToken")]
	if !ok {
		return wipeCloudResponse(req, 400, `{"error":{"code":400,"message":"bad token"}}`), nil
	}
	if strings.HasPrefix(body, "status:") {
		code, _ := strconv.Atoi(strings.TrimPrefix(body, "status:"))
		return wipeCloudResponse(req, code, fmt.Sprintf(`{"error":{"code":%d,"message":"refused"}}`, code)), nil
	}
	return wipeCloudResponse(req, 200, body), nil
}

func wipeAggregated(kind, items string, extra string) string {
	return `{"items":{"zones/us-central1-a":{"` + kind + `":` + items + `},"zones/us-east1-b":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}` + extra + `}`
}

func wipeComputePages() map[string]map[string]string {
	var instances []json.RawMessage
	_ = json.Unmarshal([]byte(wipeInstancesJSON), &instances)
	first, _ := json.Marshal(instances[:1])
	second, _ := json.Marshal(instances[1:])
	base := "/compute/v1/projects/" + runTestProject
	return map[string]map[string]string{
		base + "/aggregated/instances": {
			"":       wipeAggregated("instances", string(first), `,"nextPageToken":"page-2"`),
			"page-2": wipeAggregated("instances", string(second), ""),
		},
		base + "/aggregated/disks":            {"": wipeAggregated("disks", wipeDisksJSON, "")},
		base + "/global/firewalls":            {"": `{"items":` + wipeFirewallsJSON + `}`},
		base + "/global/snapshots":            {"": `{"items":[{"name":"prod-nightly-1","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/global/snapshots/prod-nightly-1"}]}`},
		base + "/aggregated/addresses":        {"": `{}`},
		base + "/aggregated/resourcePolicies": {"": `{}`},
	}
}

func TestGoogleWipeInventoryMatchesSDKInventory(t *testing.T) {
	legacy, sdkConfig := testRunClient(t)
	scriptInventory(t, sdkConfig)
	want, err := legacy.ObserveWipeInventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	meta := newWipeMetadataFake()
	cloud := &wipeComputeFake{t: t, pages: wipeComputePages()}
	client := wipeGoClient(t, cloud, meta)
	got, err := client.ObserveWipeInventory(context.Background())
	if err != nil {
		t.Fatal("Go inventory", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Go inventory differs from the SDK inventory\n got %+v\nwant %+v", got, want)
	}
	if cloud.calls != 7 || meta.calls["instance/service-accounts/default/token"] == 0 {
		t.Fatalf("calls = %d, metadata = %v", cloud.calls, meta.calls)
	}
	// The selected client has no SDK path, not even after a failure.
	if _, err := client.run(context.Background(), "probe", []string{"compute", "instances", "list"}); !errors.Is(err, ErrRunRejected) {
		t.Fatal("SDK dispatch admitted", err)
	}
}

func TestGoogleWipeInventoryFailsClosed(t *testing.T) {
	base := "/compute/v1/projects/" + runTestProject
	for name, mutate := range map[string]func(map[string]map[string]string, *wipeMetadataFake){
		"none": func(map[string]map[string]string, *wipeMetadataFake) {},
		"unreachable scope": func(p map[string]map[string]string, _ *wipeMetadataFake) {
			p[base+"/aggregated/disks"][""] = wipeAggregated("disks", wipeDisksJSON, `,"unreachables":["zones/us-west1-a"]`)
		},
		"scope warning": func(p map[string]map[string]string, _ *wipeMetadataFake) {
			p[base+"/aggregated/disks"][""] = strings.Replace(wipeAggregated("disks", "[]", ""), "NO_RESULTS_ON_PAGE", "UNREACHABLE", 1)
		},
		"page warning": func(p map[string]map[string]string, _ *wipeMetadataFake) {
			p[base+"/global/firewalls"][""] = `{"items":[],"warning":{"code":"UNREACHABLE"}}`
		},
		"denied": func(p map[string]map[string]string, _ *wipeMetadataFake) {
			p[base+"/aggregated/disks"][""] = "status:403"
		},
		"unprojected field": func(p map[string]map[string]string, _ *wipeMetadataFake) {
			p[base+"/global/firewalls"][""] = strings.Replace(`{"items":`+wipeFirewallsJSON+`}`, `"id":"3001"`, `"id":"3001","sourceRanges":["0.0.0.0/0"]`, 1)
		},
		"repeated token": func(p map[string]map[string]string, _ *wipeMetadataFake) {
			p[base+"/aggregated/instances"]["page-2"] = wipeAggregated("instances", "[]", `,"nextPageToken":"page-2"`)
		},
		"unknown scope key": func(p map[string]map[string]string, _ *wipeMetadataFake) {
			p[base+"/aggregated/disks"][""] = `{"items":{"zones/us-central1-a":{"disks":[],"instances":[]}}}`
		},
		"foreign disk": func(p map[string]map[string]string, _ *wipeMetadataFake) {
			p[base+"/aggregated/disks"][""] = wipeAggregated("disks", strings.Replace(wipeDisksJSON, "projects/example-project/zones/us-central1-a\"", "projects/foreign-project-42/zones/us-central1-a\"", 1), "")
		},
		"other account": func(_ map[string]map[string]string, m *wipeMetadataFake) {
			m.email = "other@example-project.iam.gserviceaccount.com"
		},
		"other project":      func(_ map[string]map[string]string, m *wipeMetadataFake) { m.project = "foreign-project-42" },
		"bad project number": func(_ map[string]map[string]string, m *wipeMetadataFake) { m.number = "0123" },
		"token type": func(_ map[string]map[string]string, m *wipeMetadataFake) {
			m.token = strings.Replace(m.token, "Bearer", "MAC", 1)
		},
		"token extra field": func(_ map[string]map[string]string, m *wipeMetadataFake) {
			m.token = strings.Replace(m.token, "{", `{"scope":"x",`, 1)
		},
		"token lifetime": func(_ map[string]map[string]string, m *wipeMetadataFake) {
			m.token = strings.Replace(m.token, "3599", "86400", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			pages := wipeComputePages()
			meta := newWipeMetadataFake()
			mutate(pages, meta)
			cloud := &wipeComputeFake{t: t, pages: pages}
			client := wipeGoClient(t, cloud, meta)
			_, err := client.ObserveWipeInventory(context.Background())
			if name == "none" {
				if err != nil || cloud.calls != 7 {
					t.Fatal("control case refused", err, cloud.calls)
				}
				return
			}
			if !errors.Is(err, ErrRunRejected) {
				t.Fatal("accepted", err)
			}
			identityFault := strings.HasPrefix(name, "other") || strings.HasPrefix(name, "bad")
			if identityFault && cloud.calls != 0 || !identityFault && !strings.HasPrefix(name, "token") && cloud.calls == 0 {
				t.Fatal("refused at the wrong step", cloud.calls)
			}
		})
	}
}

func TestGoogleMetadataClientRefusesSDKOptions(t *testing.T) {
	if _, err := NewRunClient(RunClientOptions{GoogleMetadataIdentity: true, GcloudPath: "/usr/bin/gcloud", Account: wipeGoAccount, Project: runTestProject, CommandTimeout: time.Minute, Clock: runTestClock}); err == nil {
		t.Fatal("metadata identity with an SDK executable accepted")
	}
	legacy, _ := testRunClient(t)
	if _, err := legacy.WipeRuntimeStore(WipeRuntimeStoreTarget{Account: runTestAccount, Project: runTestProject, ControlBucket: storageTestControl, Environment: "disposable-test"}); err == nil {
		t.Fatal("SDK client produced a Go wipe store")
	}
	client := wipeGoClient(t, &wipeComputeFake{t: t}, newWipeMetadataFake())
	for _, target := range []WipeRuntimeStoreTarget{
		{Account: runTestAccount, Project: runTestProject, ControlBucket: storageTestControl, Environment: "disposable-test"},
		{Account: wipeGoAccount, Project: "foreign-project-42", ControlBucket: storageTestControl, Environment: "disposable-test"},
		{Account: wipeGoAccount, Project: runTestProject, ControlBucket: "Bad_Bucket", Environment: "disposable-test"},
	} {
		if _, err := client.WipeRuntimeStore(target); err == nil {
			t.Fatal("foreign store target accepted", target)
		}
	}
}

// wipeStorageFake is one control bucket behind the official storage client.
type wipeStorageFake struct {
	t       *testing.T
	bucket  string
	objects map[string]wipeStoredObject
	next    int64
	posts   int
	deny    string
}

type wipeStoredObject struct {
	generation int64
	content    []byte
}

func (f *wipeStorageFake) metadata(name string, object wipeStoredObject) string {
	var crc [4]byte
	binary.BigEndian.PutUint32(crc[:], control.DescribeContent(object.content).CRC32C)
	raw, _ := json.Marshal(map[string]string{"bucket": f.bucket, "name": name, "generation": strconv.FormatInt(object.generation, 10), "metageneration": "1",
		"size": strconv.Itoa(len(object.content)), "crc32c": base64.StdEncoding.EncodeToString(crc[:]), "timeCreated": storageTestNow.Add(-time.Minute).Format(time.RFC3339Nano)})
	return string(raw)
}

func (f *wipeStorageFake) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") != "Bearer "+wipeGoToken || req.Header.Values("X-Goog-User-Project") != nil || req.URL.Host != "storage.googleapis.com" {
		f.t.Errorf("unbound storage request %s %s", req.Method, req.URL)
		return nil, errors.New("unbound")
	}
	q := req.URL.Query()
	objects := "/storage/v1/b/" + f.bucket + "/o"
	switch {
	case req.Method == http.MethodGet && req.URL.Path == objects:
		if f.deny == "list" {
			return wipeCloudResponse(req, 403, `{"error":{"code":403,"message":"denied"}}`), nil
		}
		if q.Get("fields") != wipeObjectNameFields || q.Get("versions") != "false" || q.Get("softDeleted") != "false" {
			f.t.Errorf("unbound list %s", req.URL.RawQuery)
		}
		names := []string{}
		for name := range f.objects {
			if strings.HasPrefix(name, q.Get("prefix")) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		items := []map[string]string{}
		for _, name := range names {
			items = append(items, map[string]string{"name": name})
		}
		raw, _ := json.Marshal(map[string]any{"items": items})
		if len(items) == 0 {
			raw = []byte(`{}`)
		}
		return wipeCloudResponse(req, 200, string(raw)), nil
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, objects+"/"):
		name := strings.TrimPrefix(req.URL.Path, objects+"/")
		object, ok := f.objects[name]
		if q.Get("alt") == "media" {
			if !ok || q.Get("generation") != strconv.FormatInt(object.generation, 10) || f.deny == "media" {
				return wipeCloudResponse(req, 404, `{"error":{"code":404,"message":"not found"}}`), nil
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}}, Body: io.NopCloser(bytes.NewReader(object.content)), Request: req}, nil
		}
		if !ok {
			return wipeCloudResponse(req, 404, `{"error":{"code":404,"message":"not found"}}`), nil
		}
		return wipeCloudResponse(req, 200, f.metadata(name, object)), nil
	case req.Method == http.MethodPost && req.URL.Path == "/upload"+objects:
		f.posts++
		if q.Get("ifGenerationMatch") != "0" || q.Get("uploadType") != "multipart" {
			f.t.Errorf("unconditional upload %s", req.URL.RawQuery)
		}
		_, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
		if err != nil {
			return nil, err
		}
		reader := multipart.NewReader(req.Body, params["boundary"])
		part, err := reader.NextPart()
		if err != nil {
			return nil, err
		}
		var head struct {
			Name, ContentType, Crc32c string
		}
		if err := json.NewDecoder(part).Decode(&head); err != nil {
			return nil, err
		}
		part, err = reader.NextPart()
		if err != nil {
			return nil, err
		}
		content, _ := io.ReadAll(part)
		if head.ContentType != "application/json" {
			f.t.Errorf("content type %q", head.ContentType)
		}
		if _, exists := f.objects[head.Name]; exists || f.deny == "create" {
			return wipeCloudResponse(req, 412, `{"error":{"code":412,"message":"conditionNotMet"}}`), nil
		}
		f.next++
		f.objects[head.Name] = wipeStoredObject{generation: f.next, content: content}
		var response map[string]string
		_ = json.Unmarshal([]byte(f.metadata(head.Name, f.objects[head.Name])), &response)
		response["contentType"] = "application/json"
		raw, _ := json.Marshal(response)
		return wipeCloudResponse(req, 200, string(raw)), nil
	}
	f.t.Errorf("unexpected storage request %s %s", req.Method, req.URL)
	return nil, errors.New("unbound")
}

func TestGoogleWipeRuntimeStoreLoadsPinnedInputsAndCreatesOnlyCanonicalRecords(t *testing.T) {
	state, err := isolation.NewPendingHarnessStateV1(isolation.HarnessStateSeed{
		ProjectID: runTestProject, Environment: "disposable-test", EnvironmentClass: "disposable",
		ManifestHash: strings.Repeat("a", 64), ApprovedPlan: isolation.PlanIdentity{ID: "plan-0123456789abcdef", Hash: strings.Repeat("b", 64)},
		OperationID: "op-0123456789abcdef", BootstrapEnvelopeHash: strings.Repeat("c", 64), ControlRecordGeneration: 1,
		Resources: isolation.HarnessResourceFingerprints{
			Network: strings.Repeat("1", 64), RoleBindings: strings.Repeat("2", 64), ServiceAccounts: strings.Repeat("3", 64),
			WipeJob: strings.Repeat("4", 64), Scheduler: strings.Repeat("5", 64), Image: strings.Repeat("6", 64),
		},
		CleanupCapabilities: isolation.InitialCleanupCapabilities(), BootstrapSteps: []string{"t7-nightly-wipe"},
		RollbackSteps: []string{"t7-nightly-wipe"}, ApprovedAt: storageTestNow.Add(-time.Hour), ApprovalValidUntil: storageTestNow.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	stateBytes, _ := state.CanonicalJSON()
	lifetime := cleanup.LifetimeRecordDocumentV1{
		SchemaVersion: cleanup.LifetimeRecordSchemaV1, ProjectID: runTestProject, RunID: "run-0a1b",
		PlanID: "plan-0123456789abcdef", PlanHash: strings.Repeat("b", 64), OperationID: "op-0123456789abcdef",
		RecordID: "lifetime-0123456789abcdef", CreatedAt: storageTestNow.Add(-6 * time.Hour), ExpiresAt: storageTestNow,
		RevocationWorkflowID: isolation.TestHarnessRevocationWorkflowID,
	}
	lifetimeBytes, err := lifetime.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	fake := &wipeStorageFake{t: t, bucket: storageTestControl, next: 100, objects: map[string]wipeStoredObject{
		wipeHarnessStateName:                          {generation: 7, content: stateBytes},
		"test/lifetime/disposable-test/run-0a1b.json": {generation: 9, content: lifetimeBytes},
	}}
	client, err := NewRunClient(RunClientOptions{GoogleMetadataIdentity: true, Account: wipeGoAccount, Project: runTestProject, CommandTimeout: 30 * time.Second, Clock: func() time.Time { return storageTestNow }})
	if err != nil {
		t.Fatal(err)
	}
	meta := newWipeMetadataFake()
	client.googleIdentity.base = googleMetadataQuotaHTTP{base: fake}
	client.googleIdentity.metadata.base = meta
	store, err := client.WipeRuntimeStore(WipeRuntimeStoreTarget{Account: wipeGoAccount, Project: runTestProject, ControlBucket: storageTestControl, Environment: "disposable-test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	loaded, err := store.LoadHarnessState(ctx)
	if err != nil || loaded.IntegritySHA256() != state.IntegritySHA256() {
		t.Fatalf("LoadHarnessState() = %s, %v", loaded.IntegritySHA256(), err)
	}
	records, err := store.LoadLifetimeRecords(ctx, storageTestNow.Add(time.Minute))
	if err != nil || len(records) != 1 || records[0].Contract.RecordGeneration != 9 {
		t.Fatalf("LoadLifetimeRecords() = %#v, %v", records, err)
	}
	history, err := store.LoadHistory(ctx)
	if err != nil || history.PriorRuns != 0 || len(history.Outstanding) != 0 {
		t.Fatalf("LoadHistory() = %#v, %v", history, err)
	}
	plan, err := cleanup.Plan(cleanup.PlanInput{
		Policy: cleanup.WipePolicy{ProjectID: runTestProject, MaxLifetime: 6 * time.Hour}, State: loaded,
		Inventory: cleanup.Inventory{ProjectID: runTestProject, Revision: strings.Repeat("d", 64), ObservedAt: storageTestNow.Add(-time.Second),
			ValidUntil: storageTestNow.Add(time.Minute), Exhaustive: true, Instances: []cleanup.InstanceObservation{}, Disks: []cleanup.DiskObservation{},
			Firewalls: []cleanup.FirewallObservation{}, Unsupported: []cleanup.UnsupportedObservation{}},
		LifetimeRecords: records, History: history, Now: storageTestNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	planRecord, err := plan.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordPlan(ctx, planRecord); err != nil {
		t.Fatal(err)
	}
	if history, err = store.LoadHistory(ctx); err != nil || history.PriorRuns != 1 {
		t.Fatalf("LoadHistory(after create) = %#v, %v", history, err)
	}
	if err := store.RecordPlan(ctx, planRecord); !errors.Is(err, control.ErrPreconditionFailed) {
		t.Fatalf("duplicate RecordPlan() error = %v", err)
	}
	if fake.posts != 2 {
		t.Fatal("uploads", fake.posts)
	}
	// A refused read never falls back to the SDK.
	for _, deny := range []string{"list", "media"} {
		fake.deny = deny
		if _, err := store.LoadLifetimeRecords(ctx, storageTestNow.Add(time.Minute)); err == nil {
			t.Fatal("refused read accepted", deny)
		}
	}
	fake.deny = ""
	if _, err := store.run(ctx, "probe", []string{"storage", "ls"}); err == nil {
		t.Fatal("Go store dispatched the SDK")
	}
	if _, _, err := store.read(ctx, "policy/other.json"); err == nil {
		t.Fatal("read outside the wipe prefixes")
	}
}
