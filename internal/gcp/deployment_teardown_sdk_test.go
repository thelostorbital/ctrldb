// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// teardownSDKFixture tells the shared lock emulation that a teardown owns the
// lock: its release is admitted only after every reviewed deletion.
type teardownSDKFixture struct {
	Operation string
	Deletions int
}

// teardownControllerReleaseCheck admits the teardown's own release only after
// every reviewed provider change and only from the held teardown lock.
func teardownControllerReleaseCheck(t *testing.T, s *storageFactorySDKState, r sdkDeploymentLockInsertTarget, record control.LockRecordV2) {
	t.Helper()
	deletions := 0
	for _, event := range s.Events {
		if strings.HasPrefix(event, "teardown-change:") {
			deletions++
		}
	}
	if deletions != s.Teardown.Deletions || slices.Contains(s.Events, "teardown-release") {
		t.Fatal("premature or repeated teardown release", deletions, s.Teardown.Deletions)
	}
	pinned := objectURL(r.Bucket, r.Object) + "#" + strconv.FormatUint(r.ExpectedGeneration, 10)
	raw, err := os.ReadFile(filepath.Join(s.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(raw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld || held.OperationID != s.Teardown.Operation {
		t.Fatal("teardown release without its own held lock")
	}
	expected, err := control.ReleasedLockRecordV2(held, record.CLIVersion)
	if err != nil || expected.RecordSHA256 != record.RecordSHA256 {
		t.Fatal("foreign teardown release")
	}
}

// teardownSDKObject is one reviewed resource as the provider holds it.
type teardownSDKObject struct {
	kind    string
	body    map[string]any
	present bool
	// gone, when set, is when an accepted deletion finishes.
	gone time.Time
}

type teardownSDKOperation struct {
	body   map[string]any
	doneAt time.Time
}

// teardownSDKProvider serves the reviewed teardown resources through the
// production official-client boundary, in front of the growth composite that
// serves control storage, lock custody and permission checks. Deletions take
// provider time at live speeds: a VM deletion runs like a VM stop.
type teardownSDKProvider struct {
	t       *testing.T
	base    http.RoundTripper
	state   string
	project string
	account string

	mu         sync.Mutex
	objects    map[string]*teardownSDKObject
	bindings   map[string]string
	removed    map[string]bool
	policyEtag int
	ops        map[string]*teardownSDKOperation
	changes    []string
}

const teardownSDKCompute = "https://www.googleapis.com/compute/v1/"

func newTeardownSDKProvider(t *testing.T, base http.RoundTripper, state, account, project string, inventory []provision.TeardownResource) *teardownSDKProvider {
	t.Helper()
	p := &teardownSDKProvider{t: t, base: base, state: state, project: project, account: account, objects: map[string]*teardownSDKObject{}, bindings: map[string]string{}, removed: map[string]bool{}, policyEtag: 1, ops: map[string]*teardownSDKOperation{}}
	prefix := "/compute/v1/projects/" + project + "/"
	protected := false
	var vm provision.TeardownResource
	var disks []provision.TeardownResource
	for _, r := range inventory {
		switch r.Kind {
		case "compute-instance-protection":
			protected = true
		case "compute-instance":
			vm = r
		case "compute-disk":
			disks = append(disks, r)
		}
	}
	vmLink := teardownSDKCompute + "projects/" + project + "/zones/" + vm.Location + "/instances/" + vm.Name
	add := func(path, kind string, body map[string]any) {
		if p.objects[path] != nil {
			t.Fatal("duplicate teardown resource", path)
		}
		p.objects[path] = &teardownSDKObject{kind: kind, body: body, present: true}
	}
	for _, r := range inventory {
		compute := map[string]any{"id": r.ID, "name": r.Name}
		switch r.Kind {
		case "compute-firewall-application", "compute-firewall-admin":
			add(prefix+"global/firewalls/"+r.ID, r.Kind, compute)
		case "compute-network":
			add(prefix+"global/networks/"+r.ID, r.Kind, compute)
		case "compute-subnetwork":
			add(prefix+"regions/"+r.Location+"/subnetworks/"+r.ID, r.Kind, compute)
		case "compute-router":
			add(prefix+"regions/"+r.Location+"/routers/"+r.ID, r.Kind, compute)
		case "compute-address":
			add(prefix+"regions/"+r.Location+"/addresses/"+r.ID, r.Kind, compute)
		case "compute-instance":
			var attached []any
			for _, d := range disks {
				attached = append(attached, map[string]any{"source": teardownSDKCompute + "projects/" + project + "/zones/" + d.Location + "/disks/" + d.Name, "autoDelete": false})
			}
			compute["creationTimestamp"], compute["zone"], compute["deletionProtection"], compute["disks"], compute["status"] = r.Created, teardownSDKCompute+"projects/"+project+"/zones/"+r.Location, protected, attached, "RUNNING"
			add(prefix+"zones/"+r.Location+"/instances/"+r.ID, r.Kind, compute)
		case "compute-disk":
			compute["creationTimestamp"], compute["zone"], compute["users"] = r.Created, teardownSDKCompute+"projects/"+project+"/zones/"+r.Location, []any{vmLink}
			add(prefix+"zones/"+r.Location+"/disks/"+r.ID, r.Kind, compute)
		case "iam-role":
			add("/v1/"+r.Name, r.Kind, map[string]any{"name": r.Name, "deleted": false, "etag": "BwX0", "stage": "GA", "includedPermissions": []any{"monitoring.timeSeries.create"}})
		case "service-account":
			add("/v1/projects/-/serviceAccounts/"+r.ID, r.Kind, map[string]any{"uniqueId": r.ID, "email": r.Name, "disabled": false, "etag": "BwX0"})
		case "secret":
			add("/v1/"+r.Name, r.Kind, map[string]any{"name": r.Name, "createTime": r.ID, "etag": `"fictional-secret"`, "replication": map[string]any{"automatic": map[string]any{}}})
		case "alert-policy":
			add("/v3/"+r.Name, r.Kind, map[string]any{"name": r.Name, "enabled": true, "combiner": "OR"})
		case "alert-channel":
			add("/v3/"+r.Name, r.Kind, map[string]any{"name": r.Name, "enabled": true, "type": "email"})
		case "metric-descriptor":
			add("/v3/"+r.Name, r.Kind, map[string]any{"name": r.Name, "type": r.ID, "metricKind": "GAUGE", "valueType": "INT64"})
		case "transfer-job":
			add("/v1/"+r.Name, r.Kind, map[string]any{"name": r.Name, "projectId": project, "status": "ENABLED", "creationTime": r.ID})
		case "project-binding":
			p.bindings[r.Name] = r.ID
		case "compute-instance-protection":
		default:
			t.Fatal("teardown kind without a provider model", r.Kind)
		}
	}
	return p
}

// change records one accepted provider change, in order, in the shared
// provider state so the lock emulation can order the release after it.
func (p *teardownSDKProvider) change(event string) {
	p.changes = append(p.changes, event)
	unlock, err := lockStorageFactoryState(p.state)
	if err != nil {
		p.t.Error("teardown provider state busy", err)
		return
	}
	defer unlock()
	raw, err := os.ReadFile(p.state)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		p.t.Error("teardown provider state unreadable", err)
		return
	}
	state.Events = append(state.Events, "teardown-change:"+event)
	if raw, err = json.Marshal(state); err != nil || os.WriteFile(p.state, raw, 0600) != nil {
		p.t.Error("teardown provider state unwritable", err)
	}
}

func (p *teardownSDKProvider) operation(scope, target string, extra map[string]any) *teardownSDKOperation {
	name := fmt.Sprintf("operation-teardown-%d", len(p.ops)+1)
	body := map[string]any{"kind": "compute#operation", "id": strconv.Itoa(9000 + len(p.ops) + 1), "name": name, "targetId": target, "status": "DONE", "progress": 100, "user": p.account, "selfLink": teardownSDKCompute + "projects/" + p.project + "/" + scope + "operations/" + name}
	for k, v := range extra {
		body[k] = v
	}
	op := &teardownSDKOperation{body: body}
	p.ops["/compute/v1/projects/"+p.project+"/"+scope+"operations/"+name] = op
	return op
}

// etag is the current project policy etag (valid base64, as Google sends).
func (p *teardownSDKProvider) etag() string {
	return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("policy-%04d", p.policyEtag)))
}

// settle finishes accepted deletions whose provider time has passed.
func (p *teardownSDKProvider) settle(now time.Time) {
	for _, o := range p.objects {
		if o.present && !o.gone.IsZero() && !now.Before(o.gone) {
			o.present = false
			if o.kind == "compute-instance" {
				for _, d := range p.objects {
					if d.kind == "compute-disk" {
						d.body["users"] = []any{}
					}
				}
			}
		}
	}
	for _, op := range p.ops {
		if !op.doneAt.IsZero() && !now.Before(op.doneAt) {
			op.body["status"] = "DONE"
		}
	}
}

func (p *teardownSDKProvider) policy(base map[string]any) map[string]any {
	// A real project policy always keeps other bindings (at least an owner).
	policy := map[string]any{"bindings": []any{map[string]any{"role": "roles/owner", "members": []any{"user:" + p.account}}}}
	for k, v := range base {
		policy[k] = v
	}
	policy["etag"] = p.etag()
	bindings, _ := policy["bindings"].([]any)
	roles := make([]string, 0, len(p.bindings))
	for role := range p.bindings {
		roles = append(roles, role)
	}
	slices.Sort(roles)
	for _, role := range roles {
		if !p.removed[role] {
			bindings = append(bindings, map[string]any{"role": role, "members": []any{p.bindings[role]}})
		}
	}
	policy["bindings"] = bindings
	policy["version"] = returnedPolicyVersion(policy["bindings"])
	return policy
}

func (p *teardownSDKProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	path := r.URL.Path
	if r.URL.Host == "cloudresourcemanager.googleapis.com" && r.Method == http.MethodPost && path == "/v1/projects/"+p.project+":getIamPolicy" {
		return p.projectPolicy(r)
	}
	p.mu.Lock()
	owned := p.owns(r)
	p.mu.Unlock()
	if !owned {
		return p.base.RoundTrip(r)
	}
	// The provider answers after its latency, as the live API does.
	if latency := providerLatency(); latency > 0 {
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(latency):
		}
		liveCountRequest(r)
	}
	p.mu.Lock()
	status, body, handled := p.serve(r)
	raw, err := json.Marshal(body)
	p.mu.Unlock()
	if !handled || err != nil {
		p.t.Error("teardown provider request not modeled", r.Method, r.URL.Path)
		return compositeJSON(501, compositeGoogleError(501, "not modeled")), nil
	}
	response := compositeJSON(status, json.RawMessage(raw))
	response.Request = r
	return response, nil
}

// owns reports whether the request addresses a reviewed teardown resource,
// one of its operations or the project policy write.
func (p *teardownSDKProvider) owns(r *http.Request) bool {
	path := r.URL.Path
	switch {
	case r.URL.Host == "cloudresourcemanager.googleapis.com":
		return r.Method == http.MethodPost && path == "/v1/projects/"+p.project+":setIamPolicy"
	case r.URL.Host == "compute.googleapis.com" && p.ops[path] != nil:
		return true
	case r.URL.Host == "compute.googleapis.com" && strings.HasSuffix(path, "/setDeletionProtection"):
		return p.objects[strings.TrimSuffix(path, "/setDeletionProtection")] != nil
	case r.URL.Host == "iam.googleapis.com" && r.Method == http.MethodGet && path == "/v1/projects/"+p.project+"/serviceAccounts":
		return true
	}
	return slices.Contains([]string{"compute.googleapis.com", "iam.googleapis.com", "secretmanager.googleapis.com", "monitoring.googleapis.com", "storagetransfer.googleapis.com"}, r.URL.Host) && p.objects[path] != nil
}

// projectPolicy adds the reviewed bindings to the project policy the
// composite publishes (or to an empty version 3 policy when it publishes none).
func (p *teardownSDKProvider) projectPolicy(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	forwarded := r.Clone(r.Context())
	forwarded.Body = io.NopCloser(bytes.NewReader(body))
	res, err := p.base.RoundTrip(forwarded)
	if err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	var base map[string]any
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &base) != nil {
		base = nil
	}
	p.mu.Lock()
	policy := p.policy(base)
	p.mu.Unlock()
	response := compositeJSON(200, policy)
	response.Request = r
	return response, nil
}

func (p *teardownSDKProvider) serve(r *http.Request) (int, any, bool) {
	p.settle(time.Now())
	path := r.URL.Path
	notFound := compositeGoogleError(404, "not found")
	switch r.URL.Host {
	case "compute.googleapis.com":
		if op := p.ops[path]; op != nil && r.Method == http.MethodGet {
			return 200, op.body, true
		}
		if target, ok := strings.CutSuffix(path, "/setDeletionProtection"); ok && r.Method == http.MethodPost {
			o := p.objects[target]
			if o == nil || o.kind != "compute-instance" {
				return 0, nil, false
			}
			q := r.URL.Query()
			if !o.present {
				return 404, notFound, true
			}
			if q.Get("deletionProtection") != "false" || q.Get("requestId") == "" {
				p.t.Error("unreviewed protection change", r.URL.RawQuery)
				return 400, compositeGoogleError(400, "bad request"), true
			}
			o.body["deletionProtection"] = false
			p.change("protection:" + fmt.Sprint(o.body["id"]))
			zone := o.body["zone"].(string)
			return 200, p.operation("zones/"+zone[strings.LastIndex(zone, "/")+1:]+"/", fmt.Sprint(o.body["id"]), map[string]any{"operationType": "setDeletionProtection", "clientOperationId": q.Get("requestId"), "zone": zone, "targetLink": teardownSDKCompute + strings.TrimPrefix(target, "/compute/v1/")}).body, true
		}
		o := p.objects[path]
		if o == nil {
			return 0, nil, false
		}
		switch r.Method {
		case http.MethodGet:
			if !o.present {
				return 404, notFound, true
			}
			return 200, o.body, true
		case http.MethodDelete:
			if !o.present || !o.gone.IsZero() {
				return 404, notFound, true
			}
			if r.URL.Query().Get("requestId") == "" {
				p.t.Error("compute deletion without request ID", path)
			}
			if o.kind == "compute-instance" && o.body["deletionProtection"] != false {
				return 400, compositeGoogleError(400, "deletion protection enabled"), true
			}
			scope := strings.TrimPrefix(path, "/compute/v1/projects/"+p.project+"/")
			scope = scope[:strings.LastIndex(scope[:strings.LastIndex(scope, "/")], "/")+1]
			if strings.HasPrefix(scope, "global/") {
				scope = "global/"
			}
			extra := map[string]any{"operationType": "delete", "targetLink": teardownSDKCompute + strings.TrimPrefix(path, "/compute/v1/")}
			if strings.HasPrefix(scope, "zones/") {
				extra["zone"] = teardownSDKCompute + "projects/" + p.project + "/" + strings.TrimSuffix(scope, "/")
			} else if strings.HasPrefix(scope, "regions/") {
				extra["region"] = teardownSDKCompute + "projects/" + p.project + "/" + strings.TrimSuffix(scope, "/")
			}
			op := p.operation(scope, fmt.Sprint(o.body["id"]), extra)
			// A VM deletion shuts the guest down first: it runs like a stop.
			d := time.Duration(0)
			if o.kind == "compute-instance" {
				d = time.Duration(liveStopNanos.Load())
			}
			o.gone = time.Now().Add(d)
			if d > 0 {
				op.body["status"], op.doneAt = "RUNNING", o.gone
			}
			p.change("delete:" + o.kind + ":" + fmt.Sprint(o.body["id"]))
			response := map[string]any{}
			for k, v := range op.body {
				response[k] = v
			}
			p.settle(time.Now())
			return 200, response, true
		}
		return 0, nil, false
	case "iam.googleapis.com", "secretmanager.googleapis.com", "monitoring.googleapis.com", "storagetransfer.googleapis.com":
		if r.URL.Host == "iam.googleapis.com" && r.Method == http.MethodGet && path == "/v1/projects/"+p.project+"/serviceAccounts" {
			accounts := []any{}
			for _, key := range slices.Sorted(maps.Keys(p.objects)) {
				if o := p.objects[key]; o.kind == "service-account" && o.present {
					accounts = append(accounts, map[string]any{"email": o.body["email"], "projectId": p.project, "uniqueId": o.body["uniqueId"]})
				}
			}
			return 200, map[string]any{"accounts": accounts}, true
		}
		o := p.objects[path]
		if o == nil {
			return 0, nil, false
		}
		switch {
		case r.Method == http.MethodGet && o.kind == "service-account" && !o.present:
			// IAM answers a deleted account with 403, not 404.
			return 403, compositeGoogleError(403, "IAM_PERMISSION_DENIED"), true
		case r.Method == http.MethodGet && o.kind == "iam-role":
			return 200, o.body, true
		case r.Method == http.MethodGet && o.kind == "transfer-job":
			return 200, o.body, true
		case r.Method == http.MethodGet:
			if !o.present {
				return 404, notFound, true
			}
			return 200, o.body, true
		case r.Method == http.MethodDelete && o.kind == "iam-role":
			if o.body["deleted"] == true || r.URL.Query().Get("etag") != o.body["etag"] {
				return 409, compositeGoogleError(409, "etag mismatch"), true
			}
			o.body["deleted"] = true
			p.change("delete:iam-role:" + fmt.Sprint(o.body["name"]))
			return 200, o.body, true
		case r.Method == http.MethodDelete && o.kind != "transfer-job":
			if !o.present {
				return 404, notFound, true
			}
			if o.kind == "secret" && r.URL.Query().Get("etag") != o.body["etag"] {
				return 409, compositeGoogleError(409, "etag mismatch"), true
			}
			o.present = false
			p.change("delete:" + o.kind + ":" + path)
			return 200, map[string]any{}, true
		case r.Method == http.MethodPatch && o.kind == "transfer-job":
			if o.body["status"] == "DELETED" {
				return 404, notFound, true
			}
			o.body["status"] = "DELETED"
			p.change("delete:transfer-job:" + path)
			return 200, o.body, true
		}
		return 0, nil, false
	case "cloudresourcemanager.googleapis.com":
		if r.Method != http.MethodPost || path != "/v1/projects/"+p.project+":setIamPolicy" {
			return 0, nil, false
		}
		var request struct {
			Policy struct {
				Etag     string `json:"etag"`
				Bindings []struct {
					Role    string   `json:"role"`
					Members []string `json:"members"`
				} `json:"bindings"`
			} `json:"policy"`
		}
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &request) != nil || request.Policy.Etag != p.etag() {
			return 409, compositeGoogleError(409, "etag mismatch"), true
		}
		kept := map[string]bool{}
		for _, b := range request.Policy.Bindings {
			if member, ok := p.bindings[b.Role]; ok && slices.Contains(b.Members, member) {
				kept[b.Role] = true
			}
		}
		count := 0
		for role := range p.bindings {
			if !p.removed[role] && !kept[role] {
				p.removed[role] = true
				count++
				p.change("binding:" + role)
			}
		}
		if count != 1 {
			p.t.Error("project policy write removed other than one reviewed binding", count)
		}
		p.policyEtag++
		return 200, p.policy(nil), true
	}
	return 0, nil, false
}

// writeTeardownApplyRecords adds the apply records the growth fixture does
// not already hold, in the shapes the apply stages write. Existing records
// (instance, disks, router, secrets, protected storage) are kept.
func writeTeardownApplyRecords(t *testing.T, s *diskGrowthSource) {
	t.Helper()
	op, project, region := s.approval.Scope().OperationID, s.inputs.Project, s.inputs.Region
	put := func(name string, v any) {
		path := filepath.Join(s.directory.Path(), name)
		if _, err := os.Lstat(path); err == nil {
			return
		}
		growthSourceWrite(t, s.directory, name, v)
	}
	verified := func(id string, proof any) {
		put("deployment-"+id+"-"+op+"-"+id+".verified.json", map[string]any{"Schema": "DeploymentNetworkResourceVerifiedV1", "RequestID": "r", "Proof": proof, "Ownership": map[string]any{}})
	}
	created := approvedAt(s.approval).Add(time.Minute).UTC()
	stamp := created.Format(time.RFC3339Nano)
	gate := "deployment-storage-admission-" + op
	put(gate+".application-firewall-verified.json", DeploymentApplicationFirewall{Schema: "DeploymentApplicationFirewallV1", Name: "ctrldb-staging-app", ID: "7001000000000000001", Operation: "operation-1"})
	put(gate+".dr-transfer-job-result.json", map[string]any{"Response": map[string]any{"name": "transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f", "creationTime": stamp}, "Succeeded": true})
	put(gate+".monitoring-descriptor-01-result.json", map[string]any{"Response": map[string]any{"name": "projects/" + project + "/metricDescriptors/custom.googleapis.com/ctrldb/host/heartbeat", "type": "custom.googleapis.com/ctrldb/host/heartbeat"}, "Succeeded": true})
	put(gate+".monitoring-policy-backup_missed-result.json", map[string]any{"Response": map[string]any{"name": "projects/" + project + "/alertPolicies/111"}, "Succeeded": true})
	put(gate+".monitoring-policy-mongodb_down-result.json", map[string]any{"Response": map[string]any{"name": "projects/" + project + "/alertPolicies/112"}, "Succeeded": true})
	put(gate+".monitoring-channel-01-result.json", map[string]any{"Response": map[string]any{"name": "projects/" + project + "/notificationChannels/221"}, "Succeeded": true})
	hostAccount := "ctrldb-host@" + project + ".iam.gserviceaccount.com"
	for _, v := range []struct{ binding, role string }{{"host-metrics-binding", "ctrldbHostMetrics"}, {"host-read-binding", "ctrldbHostRead"}} {
		put("deployment-"+v.binding+"-"+op+"-"+v.binding+".intent.json", map[string]any{"Request": provision.ResourceCreationRequest{ResourceID: v.binding, Body: json.RawMessage(`{"role":"projects/` + project + `/roles/` + v.role + `","members":["serviceAccount:` + hostAccount + `"],"condition":{"title":"","description":"","expression":""}}`)}})
		verified(v.binding, map[string]any{"Result": map[string]any{}})
	}
	for _, v := range []struct{ id, role string }{{"host-metrics-role", "ctrldbHostMetrics"}, {"escrow-writer", "ctrldbEscrowWriter"}, {"host-read-role", "ctrldbHostRead"}} {
		verified(v.id, map[string]any{"Result": IAMRoleObservation{Name: "projects/" + project + "/roles/" + v.role, Etag: "BwX0"}})
	}
	for _, id := range []string{"backup-deny", "dr-backup-deny"} {
		verified(id, map[string]any{"Result": BackupDenyObservation{Name: "policies/x/denypolicies/" + id, UID: "uid-" + id, CreatedAt: created}})
	}
	for _, id := range []string{"backup-tag-binding", "dr-backup-tag-binding"} {
		verified(id, map[string]any{"Result": BackupTagObservation{BindingName: "tagBindings/%2F%2Fstorage.googleapis.com%2Fprojects%2F_%2Fbuckets%2F" + id + "/tagValues/2", ValueID: "tagValues/2", Location: region}})
	}
	for i, id := range []string{"backup", "dr-backup"} {
		verified(id, map[string]any{"Result": map[string]any{"Bucket": control.BucketDescriptor{Identity: control.BucketIdentity{Name: project + "-ctrldb-" + id, Project: project, Location: region}, Generation: int64(1700000000000001 + i), TimeCreated: created}}})
	}
	for _, id := range []string{"backup-tag-home", "backup-tag-dr", "backup-tag-key"} {
		name := "tagValues/" + id
		if id == "backup-tag-key" {
			name = "tagKeys/1"
		}
		verified(id, map[string]any{"Result": map[string]any{"Name": name}})
	}
	for _, id := range []string{"escrow-root", "escrow-pbm", "escrow-keyfile", "escrow-cakey", "access-ca", "access-application"} {
		verified(id, map[string]any{"Result": map[string]any{"Sink": EscrowSinkIdentity{Key: id, Name: "projects/" + project + "/secrets/ctrldb-staging-" + id, CreatedAt: created}}})
	}
	for i, id := range []string{"host-identity", "transfer-identity"} {
		email := hostAccount
		if id == "transfer-identity" {
			email = "ctrldb-transfer@" + project + ".iam.gserviceaccount.com"
		}
		verified(id, map[string]any{"Identity": map[string]any{"Identity": map[string]any{"email": email, "uniqueId": "10400000000000000000" + strconv.Itoa(i+1)}, "Keys": []any{}, "Policy": map[string]any{}}})
	}
	compute := func(id, name string, regional bool) map[string]any {
		v := map[string]any{"id": id, "name": name, "creationTimestamp": stamp}
		if regional {
			v["region"] = teardownSDKCompute + "projects/" + project + "/regions/" + region
		}
		return v
	}
	verified("admin-firewall", map[string]any{"Readback": map[string]any{"Firewall": compute("4101", "ctrldb-staging-iap", false), "Dependencies": map[string]any{}}})
	verified("address", map[string]any{"Readback": map[string]any{"Address": compute("4102", "ctrldb-staging-ip", true), "Dependencies": map[string]any{}}})
	verified("router", map[string]any{"Readback": map[string]any{"Router": compute("4103", "ctrldb-staging-router", true), "NATIPs": []any{}}})
	for i, id := range []string{"restore-subnet", "subnet"} {
		subnetID := strconv.Itoa(3102 - i)
		put("deployment-subnet-"+op+"-"+id+".verified.json", map[string]any{"Schema": "DeploymentNetworkVerifiedV1", "Proof": map[string]any{"subnetId": subnetID, "subnet": compute(subnetID, "ctrldb-"+id, true)}})
	}
	put("deployment-network-"+op+"-network.verified.json", map[string]any{"Schema": "DeploymentNetworkVerifiedV1", "Proof": map[string]any{"networkId": "3001", "network": compute("3001", "ctrldb-staging", false)}})
}

// teardownSDKReview builds the review exactly as ReviewDisposableTeardown
// does from the apply's records. The growth fixture's apply is a staging
// manifest, which that command refuses before any provider read.
func teardownSDKReview(t *testing.T, c *ReadClient, s *diskGrowthSource, operation string) ([]byte, provision.TeardownReview) {
	t.Helper()
	apply := s.approval
	inventory, protected, err := readTeardownInventory(s.directory, apply.Scope().OperationID)
	if err != nil {
		t.Fatal("teardown inventory", err)
	}
	number, err := apply.ReviewedProjectNumber()
	if err != nil {
		t.Fatal(err)
	}
	creation, err := s.directory.ReadRecord("deployment-storage-admission-"+apply.Scope().OperationID+".creation.json", control.MaxEnvelopeBytes+(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	original, err := controlSubmissionFromCreation(creation, apply, apply.ValidUntil().Add(-time.Nanosecond))
	if err != nil {
		t.Fatal(err)
	}
	scope := apply.Scope()
	at := c.clock().UTC()
	review := provision.TeardownReview{
		Schema: "TeardownReviewV1", Class: "disposable", Account: scope.Account, Project: scope.Project, ProjectNumber: number,
		Environment: scope.Environment, ApplyOperationID: scope.OperationID, OperationID: operation,
		ApplyApprovalSHA256: scope.EnvelopeSHA256, ApplyApprovedAt: approvedAt(apply), ApplyPlan: apply.PlanJSON(),
		CreatedAt: at, ValidUntil: at.Add(provision.TeardownReviewValidity), Resources: inventory,
		Retained: append([]provision.TeardownRetained{
			{Name: original.original.Identity.Name, Reason: "permanent control storage holding the released lock and operation records"},
			{Name: "audit storage", Reason: "permanent audit storage with a locked retention policy"},
			{Name: "enabled Google APIs", Reason: "never disabled by CtrlDB"},
		}, protected...),
	}
	encoded, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := provision.ParseTeardownReview(encoded)
	if err != nil {
		t.Fatal("teardown review", err)
	}
	return encoded, parsed
}

// A complete disposable teardown (records, control storage custody, lock,
// every reviewed deletion through the official clients, terminal intent and
// verified release) on the synthetic provider.
func TestDeploymentTeardownCompleteThroughSDK(t *testing.T) {
	runTeardownCompleteSDK(t)
}

func runTeardownCompleteSDK(t *testing.T) {
	t.Helper()
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	f := growthReviewFixture(t)
	c, path := growthControllerStorageSDK(t, f)
	c.clock = time.Now
	// The production client's evidence lifetime.
	c.evidenceTTL = observation.MaxEvidenceLifetime
	growthControllerCostSDK(t, f, path)
	s := f.basis.source
	writeTeardownApplyRecords(t, s)
	operation := "op-7777777777777777"
	encoded, review := teardownSDKReview(t, c, s, operation)
	provider := newTeardownSDKProvider(t, c.googleIdentity.base, path, s.inputs.Account, s.inputs.Project, review.Resources)
	c.googleIdentity.base = provider
	// Every reviewed resource is one provider change: a deletion, the
	// protection change or one binding removal.
	changes := len(review.Resources)
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	state.RealClock = true
	state.Teardown = &teardownSDKFixture{Operation: operation, Deletions: changes}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareTeardownApproval(encoded, operation, review.Account, digest, review.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal("approval", err)
	}
	holder := control.BootstrapHolderV1{Account: approval.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	started := time.Now()
	result, err := c.TeardownDisposableDeployment(context.Background(), DeploymentTeardownOptions{Approval: approval, Directory: s.directory, Holder: holder, Version: "v0.0.0-test", Progress: func(stage string) { t.Log(time.Since(started).Round(100*time.Millisecond), stage) }})
	t.Log("teardown elapsed:", time.Since(started), "approval remaining:", time.Until(approval.ValidUntil()))
	if err != nil {
		t.Fatal("teardown", err)
	}
	if !result.Released || len(result.Outcomes) != len(review.Resources) {
		t.Fatal("teardown did not complete every reviewed resource", len(result.Outcomes), len(review.Resources))
	}
	for i, o := range result.Outcomes {
		r := review.Resources[i]
		want := "deleted"
		if r.Kind == "compute-instance-protection" {
			want = "protection-disabled"
		}
		if o.Step != r.Step || o.Kind != r.Kind || o.Name != r.Name || o.State != want {
			t.Fatal("unexpected outcome", o)
		}
	}
	provider.mu.Lock()
	provider.settle(time.Now())
	for key, o := range provider.objects {
		if o.present && (o.kind != "iam-role" || o.body["deleted"] != true) && (o.kind != "transfer-job" || o.body["status"] != "DELETED") {
			t.Error("reviewed resource left present", key)
		}
	}
	if len(provider.removed) != len(provider.bindings) || len(provider.changes) != changes {
		t.Error("unexpected provider changes", provider.changes)
	}
	provider.mu.Unlock()
	raw, err = os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("final state", err)
	}
	events := slices.DeleteFunc(slices.Clone(state.Events), func(event string) bool { return event == "renew" })
	if len(events) != changes+1 || events[len(events)-1] != "teardown-release" {
		t.Fatal("release not ordered after every reviewed change", events)
	}
	terminal := &deploymentWriteJournalFiles{directory: s.directory, prefix: "deployment-operation-" + operation}
	for _, kind := range []string{"deployment-terminal-intent", "deployment-terminal-result"} {
		if data, err := os.ReadFile(terminal.path(kind)); err != nil || !json.Valid(data) {
			t.Fatal("missing teardown completion evidence", kind, err)
		}
	}
	// The same approval never runs again: its journal already holds intents.
	replay, replayErr := c.TeardownDisposableDeployment(context.Background(), DeploymentTeardownOptions{Approval: approval, Directory: s.directory, Holder: holder, Version: "v0.0.0-test"})
	if replayErr == nil || replay.Released || !errors.Is(replayErr, errTeardown) {
		t.Fatal("teardown replay accepted", replayErr)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("teardown replay changed provider state")
	}
}
