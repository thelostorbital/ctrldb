// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

const backupTagListFormat = "--format=json(name,shortName)"
const backupTagCreatedFormat = "--format=json(name,shortName,createTime)"

func scriptProjected(t *testing.T, sdk, key, format, output string) {
	t.Helper()
	scriptResponse(t, sdk, key+"."+backupHash([]byte(format)), output, 0)
}

// backupStorageSDKReply emulates single-dispatch protected storage mutations
// and the provider reads that follow them. Any replay fails immediately.
func backupStorageSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	if program != backupStorageInsertProgram {
		return nil, false
	}
	var target sdkBackupStorageTarget
	// Escrow (four secrets) and application access (CA plus one secret per
	// profile) must be complete: every created secret has its single grant.
	if json.Unmarshal(payload, &target) != nil || !target.valid() || len(state.EscrowPolicies) < 6 || len(state.EscrowPolicies) != len(state.EscrowSecrets) {
		t.Fatal("backup storage target")
	}
	if state.Backup == nil {
		state.Backup = map[string]json.RawMessage{}
	}
	if state.Backup[target.Kind] != nil {
		t.Fatal("backup storage replay", target.Kind)
	}
	now := state.now().Format(time.RFC3339Nano)
	var body map[string]any
	_ = json.Unmarshal(target.Body, &body)
	var output any
	tagListing := func(group string, rows []map[string]string) {
		raw, _ := json.Marshal(rows)
		key := "resource-manager_tags_" + group + "_list"
		scriptProjected(t, state.SDK, key, backupTagCreatedFormat, string(raw))
		var short []map[string]string
		for _, row := range rows {
			short = append(short, map[string]string{"name": row["name"], "shortName": row["shortName"]})
		}
		raw, _ = json.Marshal(short)
		scriptProjected(t, state.SDK, key, backupTagListFormat, string(raw))
	}
	switch target.Kind {
	case "backup-tag-key":
		name := "tagKeys/7001"
		described := map[string]string{"name": name, "parent": body["parent"].(string), "shortName": body["shortName"].(string), "namespacedName": "example-project/" + body["shortName"].(string), "etag": "a1", "createTime": now, "updateTime": now}
		raw, _ := json.Marshal(described)
		scriptResponse(t, state.SDK, "resource-manager_tags_keys_describe_tagKeys_7001", string(raw), 0)
		tagListing("keys", []map[string]string{{"name": name, "shortName": described["shortName"], "createTime": now}})
		output = map[string]any{"name": "operations/tkc.p-1", "done": true, "response": described}
	case "backup-tag-home", "backup-tag-dr":
		id := map[string]string{"backup-tag-home": "tagValues/8001", "backup-tag-dr": "tagValues/8002"}[target.Kind]
		described := map[string]string{"name": id, "parent": body["parent"].(string), "shortName": body["shortName"].(string), "namespacedName": "example-project/ctrldb-protected/" + body["shortName"].(string), "etag": "b1", "createTime": now, "updateTime": now}
		raw, _ := json.Marshal(described)
		scriptResponse(t, state.SDK, "resource-manager_tags_values_describe_"+strings.ReplaceAll(id, "/", "_"), string(raw), 0)
		rows := []map[string]string{{"name": "tagValues/8001", "shortName": "permanent-home", "createTime": now}}
		if target.Kind == "backup-tag-dr" {
			rows = append(rows, map[string]string{"name": id, "shortName": "permanent-dr", "createTime": now})
		}
		tagListing("values", rows)
		output = map[string]any{"name": "operations/tvc.p-1", "done": true, "response": described}
	case "backup", "dr-backup":
		name := body["name"].(string)
		bucket := map[string]any{"name": name, "projectNumber": "123456789", "generation": "1790000000000001", "metageneration": "1", "timeCreated": now, "updated": now, "location": strings.ToUpper(body["location"].(string)), "locationType": "region", "storageClass": "STANDARD", "etag": "CAE=", "iamConfiguration": body["iamConfiguration"], "versioning": body["versioning"], "softDeletePolicy": map[string]any{"retentionDurationSeconds": "2592000", "effectiveTime": now}}
		if body["lifecycle"] != nil {
			bucket["lifecycle"] = body["lifecycle"]
		}
		raw, _ := json.Marshal(bucket)
		scriptResponse(t, state.SDK, "storage_buckets_describe_gs:__"+name, string(raw), 0)
		scriptResponse(t, state.SDK, "storage_buckets_get-iam-policy_gs:__"+name, `{"bindings":[{"role":"roles/storage.legacyBucketOwner","members":["projectOwner:example-project"]}],"etag":"CAE="}`, 0)
		state.Created[name] = true
		output = bucket
	case "backup-iam", "dr-backup-iam":
		if body["etag"] != "CAE=" {
			t.Fatal("bucket policy not conditioned on observed etag")
		}
		body["etag"] = "CAI="
		// The CLI selects only bindings/etag; the mutation API returns the
		// complete storage policy envelope and a version for the same policy.
		raw, _ := json.Marshal(map[string]any{"bindings": body["bindings"], "etag": body["etag"]})
		scriptResponse(t, state.SDK, "storage_buckets_get-iam-policy_gs:__"+target.Bucket, string(raw), 0)
		body["kind"] = "storage#policy"
		body["resourceId"] = "projects/_/buckets/" + target.Bucket
		body["version"] = 1
		output = body
	case "backup-tag-binding", "dr-backup-tag-binding":
		parent, value := body["parent"].(string), body["tagValue"].(string)
		namespaced := map[string]string{"tagValues/8001": "example-project/ctrldb-protected/permanent-home", "tagValues/8002": "example-project/ctrldb-protected/permanent-dr"}[value]
		binding := map[string]string{"name": "tagBindings/" + url.PathEscape(parent) + "/" + value, "parent": parent, "tagValue": value, "tagValueNamespacedName": namespaced}
		raw, _ := json.Marshal([]any{binding})
		scriptParentResponse(t, state.SDK, "resource-manager_tags_bindings_list", parent, string(raw))
		output = map[string]any{"name": "operations/rctb.1", "done": true, "response": binding}
	case "backup-deny", "dr-backup-deny":
		policy := map[string]any{"name": "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/" + target.PolicyID, "uid": "uid-" + target.PolicyID, "kind": "DenyPolicy", "etag": "d1", "createTime": now, "updateTime": now}
		for k, v := range body {
			policy[k] = v
		}
		raw, _ := json.Marshal(policy)
		scriptResponse(t, state.SDK, "iam_policies_get_"+target.PolicyID, string(raw), 0)
		var listed []map[string]string
		for _, kind := range []string{"backup-deny", "dr-backup-deny"} {
			if state.Backup[kind] != nil || kind == target.Kind {
				id := "ctrldb-staging-backup-home"
				if kind == "dr-backup-deny" {
					id = "ctrldb-staging-backup-dr"
				}
				listed = append(listed, map[string]string{"name": "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/" + id})
			}
		}
		raw, _ = json.Marshal(map[string]any{"policies": listed})
		scriptResponse(t, state.SDK, "iam_policies_list", string(raw), 0)
		output = map[string]any{"name": "operations/deny-1", "done": false}
	}
	raw, _ := json.Marshal(output)
	state.Backup[target.Kind] = raw
	state.Events = append(state.Events, target.Kind)
	persist()
	if state.Fault == "network-instance-access-install-volume-backup-uncertain" && target.Kind == "backup-deny" {
		_, _ = os.Stdout.Write(raw)
		exit(23)
	}
	return output, true
}

// verifyConnectedBackupStorage scripts pre-creation provider state, creates
// protected storage after escrow and checks original custody and replay refusal.
func verifyConnectedBackupStorage(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string) bool {
	t.Helper()
	sdk := state.SDK
	for _, group := range []string{"keys", "values"} {
		scriptProjected(t, sdk, "resource-manager_tags_"+group+"_list", backupTagListFormat, "[]")
	}
	// The provider omits the policies collection for an empty inventory.
	scriptResponse(t, sdk, "iam_policies_list", "{}", 0)
	existing := state.Fault == "network-instance-access-install-volume-backup-existing"
	if existing {
		scriptResponse(t, sdk, "iam_policies_list", `{"policies":[{"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/ctrldb-staging-backup-home","kind":"DenyPolicy","uid":"preexisting-uid"}]}`, 0)
	}
	plan := result.provider.plan
	requests, err := plan.BackupStorageRequests(time.Now().UTC())
	if err != nil {
		t.Fatal("fixture plan lacks protected backup storage", err)
	}
	for _, r := range requests {
		if r.Collection == "tagBindings" {
			var b provision.BackupTagBindingBody
			_ = json.Unmarshal(r.Body, &b)
			scriptParentResponse(t, sdk, "resource-manager_tags_bindings_list", b.Parent, "[]")
		}
	}
	// Writer incarnation reads use the reviewed e-mail address and gcloud's
	// field projection, so only the projected identity fields are returned.
	for _, kind := range []string{"host-identity", "transfer-identity"} {
		identity := result.provider.identities[kind]
		raw, err := os.ReadFile(filepath.Join(sdk, "responses", "iam_service-accounts_describe_"+identity.UniqueID))
		var full provisionedIdentityWire
		if err != nil || json.Unmarshal(raw, &full) != nil {
			t.Fatal("identity fixture", err)
		}
		raw, _ = json.Marshal(full.IAMServiceAccountObservation)
		scriptResponse(t, sdk, "iam_service-accounts_describe_"+identity.Email, string(raw), 0)
	}
	uncertain := state.Fault == "network-instance-access-install-volume-backup-uncertain"
	_, err = result.createBackupStorage(context.Background())
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("backup provider state")
	}
	var events []string
	for _, event := range state.Events {
		if slices.Contains(provision.BackupStorageKinds, event) {
			events = append(events, event)
		}
	}
	commands, commandErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if commandErr != nil {
		t.Fatal(commandErr)
	}
	for _, line := range strings.Split(string(commands), "\n") {
		if strings.Contains(line, "iam policies list ") && (!strings.Contains(line, "--format=json ") || !strings.Contains(line, "--billing-project=example-project")) {
			t.Fatal("deny absence lost full envelope or target quota project", line)
		}
	}
	if existing {
		if err == nil || !slices.Equal(events, provision.BackupStorageKinds[:9]) || len(result.BackupStorage.JSON()) != 0 || !result.provider.failed || state.Backup["backup-deny"] != nil {
			t.Fatal("existing policy did not stop before deny dispatch", err, events)
		}
		return false
	}
	if uncertain {
		if err == nil || !slices.Equal(events, provision.BackupStorageKinds[:10]) || len(result.BackupStorage.JSON()) != 0 || !result.provider.failed {
			t.Fatal("uncertain deny policy continued or was accepted", err, events)
		}
		if _, err := result.createBackupStorage(context.Background()); err == nil {
			t.Fatal("backup storage retried after uncertainty")
		}
		if _, err := enrollFixtureHost(t, result); err == nil {
			t.Fatal("enrollment admitted without verified backup storage")
		}
		return false
	}
	s := result.provider.backup
	if err != nil || !slices.Equal(events, provision.BackupStorageKinds) || len(result.BackupStorage.JSON()) == 0 || result.provider.phase != "backup-storage-verified" {
		t.Fatal("backup storage creation", err, events)
	}
	if s.tagKey != "tagKeys/7001" || s.tagValues[BackupHome] != "tagValues/8001" || s.tagValues[BackupDR] != "tagValues/8002" || s.deny[BackupHome] != "uid-ctrldb-staging-backup-home" || s.deny[BackupDR] != "uid-ctrldb-staging-backup-dr" || s.buckets[BackupHome].Generation != 1790000000000001 || s.buckets[BackupDR].Identity.Location == s.buckets[BackupHome].Identity.Location {
		t.Fatal("protected storage not bound to original creations", s.tagKey, s.tagValues, s.deny)
	}
	before, _ := os.ReadFile(path)
	if _, err := result.createBackupStorage(context.Background()); err == nil {
		t.Fatal("backup storage replay")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("backup storage replay changed provider")
	}
	return true
}

func TestApprovedBackupStorageThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-backup"})
}

func TestApprovedBackupStorageUncertainThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-backup-uncertain"})
}

func TestBackupStorageRequiresVerifiedEscrow(t *testing.T) {
	for _, r := range []*approvedDeploymentPrerequisites{nil, {}, {provider: &approvedPrivateNetwork{phase: "host-runtime-staged"}}} {
		if raw, err := r.createBackupStorage(context.Background()); err == nil || len(raw) != 0 {
			t.Fatal("backup storage without escrow custody")
		}
	}
}

func TestBackupStorageTargetRejectsUnboundDispatch(t *testing.T) {
	base := sdkBackupStorageTarget{Account: "operator@example.invalid", Project: "example-project", RequestID: "01234567-89ab-4cde-8f01-23456789abcd", Body: json.RawMessage(`{}`)}
	valid := map[string]func(*sdkBackupStorageTarget){
		"backup-tag-key":     func(x *sdkBackupStorageTarget) {},
		"backup-iam":         func(x *sdkBackupStorageTarget) { x.Bucket = "example-backups" },
		"backup-tag-binding": func(x *sdkBackupStorageTarget) { x.Location = "us-central1" },
		"backup-deny": func(x *sdkBackupStorageTarget) {
			x.PolicyID, x.Parent = "ctrldb-staging-backup-home", "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies"
		},
	}
	for kind, set := range valid {
		target := base
		target.Kind = kind
		set(&target)
		if !target.valid() {
			t.Fatal("reviewed target rejected", kind)
		}
		misplaced := target
		misplaced.Kind = "dr-backup"
		if kind != "backup-tag-key" && misplaced.valid() {
			t.Fatal("binding fields accepted on another kind", kind)
		}
	}
	for name, target := range map[string]sdkBackupStorageTarget{
		"unknown kind":   {Account: base.Account, Project: base.Project, RequestID: base.RequestID, Kind: "backup-delete", Body: base.Body},
		"foreign parent": {Account: base.Account, Project: base.Project, RequestID: base.RequestID, Kind: "backup-deny", PolicyID: "ctrldb-x-backup", Parent: "policies/cloudresourcemanager.googleapis.com%2Forganizations%2F1/denypolicies", Body: base.Body},
		"retry id":       {Account: base.Account, Project: base.Project, RequestID: "again", Kind: "backup", Body: base.Body},
	} {
		if target.valid() {
			t.Fatal("unbound backup dispatch accepted:", name)
		}
	}
}

// Every reviewed step's create-time probe must be an admissible contextual
// troubleshooter target; an inadmissible one only fails mid-chain.
func TestBackupStorageProbesAreAdmissibleTargets(t *testing.T) {
	for _, kind := range provision.BackupStorageKinds {
		probe, ok := backupStorageProbe(kind, "operator@example.invalid", "example-project", "tagKeys/7001", "example-backups")
		target := sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Probe: probe}
		if !ok || probe.StepID != kind || probe.Permission == "" || !target.valid() {
			t.Fatal("inadmissible backup probe", kind, probe)
		}
	}
	for _, kind := range []string{"backup-tag-home", "backup-iam"} {
		if _, ok := backupStorageProbe(kind, "operator@example.invalid", "example-project", "", ""); ok {
			t.Fatal("probe without original predecessor", kind)
		}
	}
	// The tag-key relation admits only value creation on a numeric key.
	probe, _ := backupStorageProbe("backup-tag-home", "operator@example.invalid", "example-project", "tagKeys/7001", "")
	for name, edit := range map[string]func(*IAMProbe){
		"other permission": func(p *IAMProbe) { p.Permission = "resourcemanager.tagKeys.delete" },
		"named key": func(p *IAMProbe) {
			p.ResourceName, p.FullResourceName = "tagKeys/protected", "//cloudresourcemanager.googleapis.com/tagKeys/protected"
		},
		"value resource": func(p *IAMProbe) {
			p.ResourceName, p.FullResourceName = "tagValues/8001", "//cloudresourcemanager.googleapis.com/tagValues/8001"
		},
		"wrong full name": func(p *IAMProbe) { p.FullResourceName = "//cloudresourcemanager.googleapis.com/tagKeys/7002" },
	} {
		changed := probe
		edit(&changed)
		if (sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Probe: changed}).valid() {
			t.Fatal("unsafe tag probe admitted", name)
		}
	}
}

func TestBackupDenyPolicyAbsentRequiresCompleteEnvelope(t *testing.T) {
	name := "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/"
	for _, tc := range []struct {
		name, raw string
		ok        bool
	}{
		{"omitted empty", `{}`, true},
		{"empty", `{"policies":[]}`, true},
		{"other policy", `{"policies":[{"name":"` + name + `other-guard"}]}`, true},
		{"metadata", `{"policies":[{"name":"` + name + `other-guard","uid":"fictional-uid","kind":"DenyPolicy","displayName":"guard","annotations":{"purpose":"example"},"createTime":"2026-01-01T00:00:00Z","updateTime":"2026-01-01T00:00:00Z"}]}`, true},
		{"unknown metadata", `{"policies":[{"name":"` + name + `other-guard","unexpected":true}]}`, false},
		{"wrong kind", `{"policies":[{"name":"` + name + `other-guard","kind":"Unknown"}]}`, false},
		{"existing target", `{"policies":[{"name":"` + name + `wanted-policy"}]}`, false},
		{"old projection", `null`, false},
		{"bare array", `[]`, false},
		{"null collection", `{"policies":null}`, false},
		{"partial inventory", `{"policies":[],"nextPageToken":"next"}`, false},
		{"null pagination", `{"nextPageToken":null}`, false},
		{"empty pagination", `{"policies":[],"nextPageToken":""}`, true},
		{"case alias", `{"Policies":[]}`, false},
		{"duplicate key", `{"policies":[],"policies":[]}`, false},
		{"unknown key", `{"items":[]}`, false},
		{"trailing data", `{} {}`, false},
		{"missing name", `{"policies":[{}]}`, false},
		{"wrong name case", `{"policies":[{"Name":"` + name + `other-guard"}]}`, false},
		{"null name", `{"policies":[{"name":null}]}`, false},
		{"wrong parent", `{"policies":[{"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2F987654321/denypolicies/other-guard"}]}`, false},
		{"invalid id", `{"policies":[{"name":"` + name + `bad/id"}]}`, false},
		{"duplicate policy", `{"policies":[{"name":"` + name + `other-guard"},{"name":"` + name + `other-guard"}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := backupDenyPolicyAbsent([]byte(tc.raw), "123456789", "wanted-policy"); (err == nil) != tc.ok {
				t.Fatalf("absence accepted=%v, want %v", err == nil, tc.ok)
			}
		})
	}
}

func TestIAMPolicyCommandsPinTargetQuotaProject(t *testing.T) {
	common := commandContext{account: "operator@example.invalid", project: "example-project"}
	for _, verb := range []string{"get", "list"} {
		args := globalArguments(common, "iam", "policies", verb, "--kind=denypolicies")
		if !slices.Contains(args, "--billing-project=example-project") || !slices.Contains(args, "--project=example-project") || !slices.Contains(args, "--account=operator@example.invalid") {
			t.Fatal("IAM policy request did not pin resource, quota and identity", args)
		}
	}
	if slices.Contains(globalArguments(common, "compute", "instances", "list"), "--billing-project=example-project") {
		t.Fatal("IAM-specific quota selection changed unrelated requests")
	}
}

func TestApprovedBackupStorageRejectsExistingDenyBeforeDispatch(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-backup-existing"})
}
