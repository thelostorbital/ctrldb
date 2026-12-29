// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// registerCompositeGoogleRoutes installs the official-API handlers that the
// production ADC composite reaches. Each handler reads and updates the same
// synthetic provider state as the SDK fixture.
func registerCompositeGoogleRoutes(f *compositeGoogleFake) {
	f.route(http.MethodPost, "policytroubleshooter.googleapis.com", `/v3beta/iam:troubleshoot`, compositeTroubleshoot)
	f.route(http.MethodGet, "serviceusage.googleapis.com", `/v1/projects/([0-9]+)/services`, compositeEnabledServices)
	f.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b/([a-z0-9._-]+)`, compositeBucketGet)
	f.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b/([a-z0-9._-]+)/iam`, compositeBucketPolicy)
	f.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b/([a-z0-9._-]+)/iam/testPermissions`, compositeStorageTestPermissions)
	f.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b/([a-z0-9._-]+)/o/(.+)/iam/testPermissions`, compositeStorageTestPermissions)
	f.route(http.MethodGet, "storage.googleapis.com", `/storage/v1/b/([a-z0-9._-]+)/o/(.+)`, compositeObjectGet)
	f.route(http.MethodGet, "compute.googleapis.com", `/compute/v1/projects/([a-z0-9-]+)/zones/([a-z0-9-]+)/machineTypes`, compositeMachineTypes)
	f.route(http.MethodGet, "compute.googleapis.com", `/compute/v1/projects/([a-z0-9-]+)/global/images/family/([a-z0-9-]+)`, compositeImageFamily)
	f.route(http.MethodGet, "compute.googleapis.com", `/compute/v1/projects/(ubuntu-os-cloud)/global/images/([a-z0-9-]+)`, compositeImage)
	f.route(http.MethodGet, "compute.googleapis.com", `/compute/v1/projects/([a-z0-9-]+)`, compositeScriptedRoute("compute_project-info_describe"))
	f.route(http.MethodGet, "compute.googleapis.com", `/compute/v1/projects/([a-z0-9-]+)/zones/([a-z0-9-]+)/instanceSettings`, compositeScriptedRoute("compute_project-zonal-metadata_describe"))
	registerCompositeComputeRoutes(f)
	f.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v3/tagKeys`, compositeTagKeys)
	f.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v3/tagKeys/([0-9]+)`, compositeTagDescribe("keys", "tagKeys"))
	f.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v3/tagValues`, compositeTagValues)
	f.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v3/tagValues/([0-9]+)`, compositeTagDescribe("values", "tagValues"))
	f.route(http.MethodGet, "cloudresourcemanager.googleapis.com", `/v3/tagBindings`, compositeTagBindings)
	// Bindings on regional resources such as buckets use the location endpoint.
	f.route(http.MethodGet, "[a-z0-9-]+-cloudresourcemanager.googleapis.com", `/v3/tagBindings`, compositeTagBindings)
	f.route(http.MethodGet, "iam.googleapis.com", `/v2/policies/cloudresourcemanager\.googleapis\.com%2Fprojects%2F([0-9]+)/denypolicies`, compositeDenyPolicies)
	f.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets`, compositeSecrets)
	f.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets/([A-Za-z0-9_-]+)`, compositeSecret)
	f.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets/([A-Za-z0-9_-]+):getIamPolicy`, compositeSecretPolicy)
	f.route(http.MethodGet, "secretmanager.googleapis.com", `/v1/projects/([a-z0-9-]+)/secrets/([A-Za-z0-9_-]+)/versions`, compositeSecretVersions)
	f.route(http.MethodGet, "oslogin.googleapis.com", `/v1/users/([^/]+)/loginProfile`, compositeLoginProfile)
	f.route(http.MethodPost, "cloudresourcemanager.googleapis.com", `/v1/projects/([a-z0-9-]+):getEffectiveOrgPolicy`, compositeEffectiveOrgPolicy)
	f.route(http.MethodPost, "cloudresourcemanager.googleapis.com", `/v1/projects/([a-z0-9-]+):getIamPolicy`, compositeProjectPolicy)
	f.route(http.MethodPost, "cloudresourcemanager.googleapis.com", `/v1/projects/([a-z0-9-]+):getAncestry`, compositeAncestry)
	f.route(http.MethodGet, "cloudbilling.googleapis.com", `/v1/services/([A-F0-9-]+)/skus`, compositeSKUs)
	f.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+)/roles`, compositeRoles)
	f.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+)/roles/([A-Za-z0-9_.]+)`, compositeRole)
	f.route(http.MethodGet, "iam.googleapis.com", `/v1/roles/([A-Za-z0-9_.]+)`, compositePredefinedRole)
	f.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+)/serviceAccounts`, compositeServiceAccounts)
	f.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+|-)/serviceAccounts/([^/:]+)`, compositeServiceAccount)
	f.route(http.MethodGet, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+|-)/serviceAccounts/([^/:]+)/keys`, compositeServiceAccountKeys)
	f.route(http.MethodPost, "iam.googleapis.com", `/v1/projects/([a-z0-9-]+|-)/serviceAccounts/([^/:]+):getIamPolicy`, compositeServiceAccountPolicy)
	f.route(http.MethodGet, "iam.googleapis.com", `/v2/policies/cloudresourcemanager\.googleapis\.com%2Fprojects%2F([0-9]+)/denypolicies/([a-z0-9-]+)`, compositeDenyPolicy)
}

// compositeTroubleshoot mirrors the storage-factory SDK decisions: the
// project deletion guard denies bucket and project deletion, the
// ownership-transient fault denies the first lock write once, and every
// other probed permission is granted.
func compositeTroubleshoot(f *compositeGoogleFake, r *http.Request, _ []string, state *storageFactorySDKState) (int, any, bool) {
	raw, err := io.ReadAll(r.Body)
	var input struct {
		AccessTuple struct {
			Principal        string `json:"principal"`
			FullResourceName string `json:"fullResourceName"`
			Permission       string `json:"permission"`
			ConditionContext *struct {
				Resource struct {
					Name    string `json:"name"`
					Service string `json:"service"`
					Type    string `json:"type"`
				} `json:"resource"`
			} `json:"conditionContext,omitempty"`
		} `json:"accessTuple"`
	}
	if err != nil || json.Unmarshal(raw, &input) != nil || input.AccessTuple.Permission == "" {
		return 400, compositeGoogleError(400, "invalid troubleshoot request"), false
	}
	tuple := input.AccessTuple
	// Like Policy Troubleshooter, refuse a Cloud Storage object as the resource
	// (INVALID_RESOURCE_NAME); objects belong in the condition context.
	if strings.Contains(tuple.FullResourceName, "/objects/") {
		return 400, compositeGoogleError(400, "fullResourceName is not a valid name"), false
	}
	resourceName := ""
	if tuple.ConditionContext != nil {
		resourceName = tuple.ConditionContext.Resource.Name
	}
	overall, allow, deny, boundary := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"
	persist := false
	// Scenario-specific decisions the SDK fixture answers from GrowthIAM.
	resourceService, resourceType := "", ""
	if tuple.ConditionContext != nil {
		resourceService, resourceType = tuple.ConditionContext.Resource.Service, tuple.ConditionContext.Resource.Type
	}
	recorded := false
	for _, decision := range state.GrowthIAM {
		var wire diskLabelIAMWire
		if json.Unmarshal(decision, &wire) != nil {
			continue
		}
		d := wire.Decision
		if d.Tuple.Principal == tuple.Principal && d.Tuple.Resource == tuple.FullResourceName && d.Tuple.Permission == tuple.Permission &&
			wire.Context.Resource.Name == resourceName && wire.Context.Resource.Service == resourceService && wire.Context.Resource.Type == resourceType {
			overall, allow, deny, boundary = d.Overall, d.Allow, d.Deny, d.Boundary
			recorded = true
			break
		}
	}
	notGranted := func() { overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED" }
	permission, fault := tuple.Permission, state.Fault
	if recorded {
		fault = ""
	}
	switch {
	case recorded:
	case permission == "storage.buckets.delete" || permission == "resourcemanager.projects.delete":
		overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
	case fault == "ownership-transient" && !state.TransientDenied && permission == "storage.objects.create" && strings.Contains(resourceName, "/objects/locks/"):
		notGranted()
		state.TransientDenied, persist = true, true
	// The same scenario decisions the SDK fixture's IAM programs return.
	case strings.HasPrefix(fault, "preflight-denied-") && permission == "iam.denypolicies."+strings.TrimPrefix(fault, "preflight-denied-"):
		notGranted()
	case fault == "preflight-unknown" && permission == "iam.denypolicies.create":
		overall, allow = "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_UNKNOWN_INFO"
	case fault == "preflight-unavailable" && permission == "iam.denypolicies.create":
		return 503, compositeGoogleError(503, "troubleshooter unavailable"), false
	case fault == "network-denied" && permission == "compute.networks.create",
		fault == "network-subnet-denied" && permission == "compute.subnetworks.create" && state.Subnet == nil,
		fault == "network-restore-denied" && permission == "compute.subnetworks.create" && state.Subnet != nil,
		fault == "network-address-denied" && permission == "compute.addresses.createInternal",
		fault == "network-egress-denied" && permission == "compute.routers.create",
		fault == "network-disks-denied" && permission == "compute.disks.setLabels" && len(state.Disks) == 1,
		fault == "network-instance-access-denied" && permission == "resourcemanager.projects.setIamPolicy",
		fault == "network-firewall-denied" && permission == "compute.firewalls.create",
		fault == "network-identity-denied" && permission == "iam.serviceAccounts.create",
		fault == "network-instance-denied" && permission == "compute.instances.setServiceAccount",
		fault == "owner-permission" && permission == "storage.objects.create",
		fault == "policy-permission" && permission == "storage.objects.create" && strings.Contains(resourceName, "/objects/policy/"):
		notGranted()
	case fault == "network-instance-access-install-denied" && permission == "compute.instances.osAdminLogin":
		notGranted()
		state.Events, persist = append(state.Events, "installer-login-denied"), true
	}
	// Host control-read bindings are probed for the host service account on
	// the control bucket; the SDK fixture records them as events.
	// The SDK fixture recognizes them by step label; the API request carries
	// the host identity principal and the control bucket instead.
	host := state.Identities["host-identity"].Email
	controlBucket := ""
	for name := range state.Buckets {
		if strings.HasSuffix(name, "-ctrldb-state") {
			controlBucket = name
		}
	}
	hostPrincipal := host != "" && (tuple.Principal == host || tuple.Principal == "serviceAccount:"+host)
	if hostPrincipal && controlBucket != "" && strings.HasPrefix(tuple.Permission, "storage.") && strings.HasPrefix(tuple.FullResourceName, "//storage.googleapis.com/projects/_/buckets/"+controlBucket) {
		state.Events = append(state.Events, "host-control-read:"+tuple.Permission)
		persist = true
		if state.Fault == "network-instance-access-bucket-denied" && tuple.Permission == "storage.buckets.get" {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
	}
	if os.Getenv("CTRLDB_COMPOSITE_FAKE_LOG") != "" {
		f.t.Logf("composite fake troubleshoot: %s %s %s %s -> %s", tuple.Principal, tuple.Permission, tuple.FullResourceName, resourceName, overall)
	}
	out := map[string]any{
		"accessTuple":            input.AccessTuple,
		"overallAccessState":     overall,
		"allowPolicyExplanation": map[string]any{"allowAccessState": allow},
		"denyPolicyExplanation":  map[string]any{"denyAccessState": deny},
		"pabPolicyExplanation":   map[string]any{"principalAccessBoundaryAccessState": boundary},
	}
	return 200, out, persist
}

// compositeServices are the APIs the synthetic project has enabled, matching
// the SDK fixture, which reports every requested service enabled unless the
// scenario lists it in DisabledServices.
var compositeServices = []string{
	"cloudresourcemanager.googleapis.com", "cloudscheduler.googleapis.com", "compute.googleapis.com",
	"iam.googleapis.com", "iamcredentials.googleapis.com", "iap.googleapis.com", "logging.googleapis.com",
	"monitoring.googleapis.com", "oslogin.googleapis.com", "policytroubleshooter.googleapis.com",
	"run.googleapis.com", "secretmanager.googleapis.com", "serviceusage.googleapis.com",
	"storage.googleapis.com", "storagetransfer.googleapis.com",
}

func compositeEnabledServices(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.number || r.URL.Query().Get("filter") != "state:ENABLED" || r.URL.Query().Get("pageToken") != "" {
		return 400, compositeGoogleError(400, "unexpected service list"), false
	}
	services := []map[string]any{}
	for _, name := range compositeServices {
		if slices.Contains(state.DisabledServices, name) {
			continue
		}
		services = append(services, map[string]any{"name": "projects/" + f.number + "/services/" + name, "parent": "projects/" + f.number, "config": map[string]any{"name": name}, "state": "ENABLED"})
	}
	return 200, map[string]any{"services": services}, false
}

// compositeDenyPolicy serves the retained project deletion guard, the only
// deny policy the synthetic project has.
func compositeDenyPolicy(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if f.guardID != "" && match[2] == f.guardID && match[1] == f.number {
		// Scenarios replace or corrupt the guard in shared state.
		return 200, state.Guard, false
	}
	if raw, ok := compositeScripted(state, "iam_policies_get_"+match[2]); ok && match[1] == f.number {
		return 200, raw, false
	}
	var guard struct {
		Name string `json:"name"`
	}
	if match[1] != f.number || json.Unmarshal(state.Guard, &guard) != nil || !strings.HasSuffix(guard.Name, "/denypolicies/"+match[2]) {
		return 404, compositeGoogleError(404, "deny policy not found"), false
	}
	return 200, state.Guard, false
}

// compositeBucketGet returns a bucket's metadata once the synthetic provider
// has created it, and a not-found error before that.
func compositeBucketGet(_ *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if !state.Created[match[1]] {
		return 404, compositeGoogleError(404, "bucket not found"), false
	}
	raw, ok := state.Buckets[match[1]]
	if !ok {
		var status int
		if raw, status = compositeScriptedStatus(state, "storage_buckets_describe_gs:__"+match[1]); status != http.StatusOK {
			return status, compositeGoogleError(status, "bucket unavailable"), false
		}
	}
	return 200, raw, false
}

// compositeObject finds the control-plane object the SDK fixture recorded:
// the ownership record, the lock, or a policy seed.
func compositeObject(state *storageFactorySDKState, bucket, name string) map[string]any {
	metadata := state.Owner
	if strings.HasPrefix(name, "locks/") {
		metadata = state.Lock
	} else if strings.HasPrefix(name, "policy/") {
		metadata = state.Policies[name]
	}
	if metadata == nil || metadata["bucket"] != bucket || metadata["name"] != name {
		return nil
	}
	return metadata
}

// compositeObjectGet serves object metadata, or with alt=media the exact
// content of the requested generation that the SDK fixture retained.
func compositeObjectGet(_ *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	metadata := compositeObject(state, match[1], match[2])
	if metadata == nil && r.URL.Query().Get("alt") != "media" {
		// Objects the fixture publishes only as a describe response (PITR
		// oplog chunks) are served from that same response, as before.
		key := "storage_objects_describe_" + strings.ReplaceAll(objectURL(match[1], match[2]), "/", "_")
		raw, status := compositeScriptedFields(state, key, r.URL.Query().Get("fields"))
		if status == http.StatusOK {
			return 200, raw, false
		}
		if status != http.StatusNotFound {
			return status, compositeGoogleError(status, "object read failed"), false
		}
	}
	if metadata == nil && r.URL.Query().Get("alt") == "media" {
		// Describe-only objects (PITR oplog chunks) have content only as
		// the pinned download of the exact requested generation.
		generation := r.URL.Query().Get("generation")
		pinned := objectURL(match[1], match[2]) + "#" + generation
		if content, err := os.ReadFile(filepath.Join(state.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"))); generation != "" && err == nil {
			return 200, compositeMedia{content, generation}, false
		}
	}
	if metadata == nil {
		return 404, compositeGoogleError(404, "object not found"), false
	}
	generation, _ := metadata["generation"].(string)
	if g := r.URL.Query().Get("generation"); g != "" && g != generation {
		return 404, compositeGoogleError(404, "object generation not found"), false
	}
	if r.URL.Query().Get("alt") != "media" {
		return 200, metadata, false
	}
	pinned := objectURL(match[1], match[2]) + "#" + generation
	content, err := os.ReadFile(filepath.Join(state.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	if err != nil {
		return 404, compositeGoogleError(404, "object content not found"), false
	}
	return 200, compositeMedia{content, generation}, false
}

// compositeStorageTestPermissions answers bucket and object testIamPermissions
// with the same decisions as compositeTroubleshoot: the deletion guard denies
// bucket deletion and everything else requested is held.
func compositeStorageTestPermissions(_ *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if !state.Created[match[1]] {
		return 404, compositeGoogleError(404, "bucket not found"), false
	}
	held := []string{}
	for _, permission := range r.URL.Query()["permissions"] {
		if permission != "storage.buckets.delete" {
			held = append(held, permission)
		}
	}
	return 200, map[string]any{"kind": "storage#testIamPermissionsResponse", "permissions": held}, false
}

// compositeMachineTypes lists the one machine type the SDK fixture offers.
func compositeMachineTypes(f *compositeGoogleFake, _ *http.Request, match []string, _ *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project || match[2] != "us-central1-a" {
		return 404, compositeGoogleError(404, "zone not found"), false
	}
	base := "https://www.googleapis.com/compute/v1/projects/" + f.project + "/zones/us-central1-a"
	return 200, map[string]any{"items": []map[string]any{{"name": "e2-standard-2", "zone": "us-central1-a", "guestCpus": 2, "memoryMb": 8192, "isSharedCpu": false, "selfLink": base + "/machineTypes/e2-standard-2"}}}, false
}

// compositeSKUs serves the single public pricing page the SDK fixture holds
// for each catalog service, counting reads the same way.
func compositeSKUs(_ *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	page, ok := state.PricingPages["services/"+match[1]]
	if !ok || r.URL.Query().Get("pageToken") != "" || r.URL.Query().Get("currencyCode") != "USD" {
		return 404, compositeGoogleError(404, "catalog not found"), false
	}
	state.PricingReads++
	if state.Fault == "price-read-failed" {
		return 503, compositeGoogleError(503, "pricing unavailable"), true
	}
	return 200, page, true
}

// compositeAccounts is the project's service accounts: the default Compute
// account the SDK fixture lists, then every identity it created.
func compositeAccounts(f *compositeGoogleFake, state *storageFactorySDKState) []any {
	accounts := []any{map[string]any{"email": f.number + "-compute@developer.gserviceaccount.com", "projectId": f.project, "uniqueId": f.number}}
	kinds := make([]string, 0, len(state.Identities))
	for kind := range state.Identities {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	for _, kind := range kinds {
		accounts = append(accounts, state.Identities[kind])
	}
	return accounts
}

func compositeServiceAccounts(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project || r.URL.Query().Get("pageToken") != "" {
		return 400, compositeGoogleError(400, "unexpected service account list"), false
	}
	return 200, map[string]any{"accounts": compositeAccounts(f, state)}, false
}

// compositeScripted returns a response the SDK fixture published for the
// equivalent gcloud command, so both transports observe the same provider
// data, including scenario-specific substitutions.
//
// Like scriptedHelperResponse, a "<key>.1" sequence advances the shared
// "<key>.count", so an SDK read and a native read consume the same next
// response. A scripted non-zero exit is reported by compositeScriptedStatus.
func compositeScripted(state *storageFactorySDKState, key string) (json.RawMessage, bool) {
	raw, status := compositeScriptedStatus(state, key)
	return raw, status == http.StatusOK
}

// compositeScriptedFields prefers the response published for the gcloud
// projection with the same field list as the native request.
func compositeScriptedFields(state *storageFactorySDKState, key, fields string) (json.RawMessage, int) {
	if fields != "" {
		projected := key + "." + backupHash([]byte("--format=json("+fields+")"))
		if _, err := os.Stat(filepath.Join(state.SDK, "responses", projected)); err == nil {
			return compositeScriptedStatus(state, projected)
		}
		if _, err := os.Stat(filepath.Join(state.SDK, "responses", projected+".1")); err == nil {
			return compositeScriptedStatus(state, projected)
		}
	}
	return compositeScriptedStatus(state, key)
}

func compositeScriptedStatus(state *storageFactorySDKState, key string) (json.RawMessage, int) {
	base := filepath.Join(state.SDK, "responses", key)
	path := base
	if _, err := os.Stat(base + ".1"); err == nil {
		countData, _ := os.ReadFile(base + ".count")
		count, _ := strconv.Atoi(strings.TrimSpace(string(countData)))
		count++
		if os.WriteFile(base+".count", []byte(strconv.Itoa(count)), 0o600) != nil {
			return nil, http.StatusInternalServerError
		}
		path = base + "." + strconv.Itoa(count)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, http.StatusNotFound
	}
	if code, err := os.ReadFile(path + ".exit"); err == nil && strings.TrimSpace(string(code)) != "0" {
		return nil, http.StatusForbidden
	}
	if !json.Valid(raw) {
		return nil, http.StatusInternalServerError
	}
	return raw, http.StatusOK
}

// compositeProjectPolicy serves the project allow policy the SDK fixture
// currently publishes.
func compositeProjectPolicy(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project {
		return 404, compositeGoogleError(404, "project not found"), false
	}
	raw, status := compositeScriptedFields(state, "projects_get-iam-policy_"+match[1], r.URL.Query().Get("fields"))
	if status != http.StatusOK {
		return status, compositeGoogleError(status, "project policy unavailable"), false
	}
	return 200, raw, false
}

func compositeAccountID(state *storageFactorySDKState, emailOrID string) (string, bool) {
	for _, identity := range state.Identities {
		if identity.Email == emailOrID || identity.UniqueID == emailOrID {
			return identity.UniqueID, true
		}
	}
	return "", false
}

func compositeServiceAccountKeys(_ *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if _, ok := compositeAccountID(state, match[2]); !ok || r.URL.Query().Get("keyTypes") != "USER_MANAGED" {
		return 404, compositeGoogleError(404, "service account not found"), false
	}
	raw, ok := compositeScripted(state, "iam_service-accounts_keys_list")
	var keys []any
	if !ok || json.Unmarshal(raw, &keys) != nil {
		keys = []any{}
	}
	return 200, map[string]any{"keys": keys}, false
}

func compositeServiceAccountPolicy(_ *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	id, ok := compositeAccountID(state, match[2])
	if !ok {
		return 404, compositeGoogleError(404, "service account not found"), false
	}
	if raw, ok := compositeScripted(state, "iam_service-accounts_get-iam-policy_"+id); ok {
		return 200, raw, false
	}
	return 200, map[string]any{"etag": "ACAB"}, false
}

func compositeServiceAccount(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if id, ok := compositeAccountID(state, match[2]); ok {
		if raw, ok := compositeScripted(state, "iam_service-accounts_describe_"+id); ok {
			return 200, raw, false
		}
	}
	for _, identity := range state.Identities {
		if identity.Email == match[2] || identity.UniqueID == match[2] {
			return 200, identity, false
		}
	}
	return 404, compositeGoogleError(404, "service account not found"), false
}

// Public boot images come from the image project the SDK fixture describes.
func compositeImageFamily(_ *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if raw, ok := compositeScripted(state, "compute_images_describe-from-family_"+match[2]); ok && match[1] == "ubuntu-os-cloud" {
		return 200, raw, false
	}
	return 404, compositeGoogleError(404, "image family not found"), false
}

func compositeImage(_ *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if raw, ok := compositeScripted(state, "compute_images_describe_"+match[2]); ok {
		return 200, raw, false
	}
	return 404, compositeGoogleError(404, "image not found"), false
}

// compositeEffectiveOrgPolicy returns the effective constraint the SDK
// fixture describes for the project.
func compositeEffectiveOrgPolicy(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	var input struct {
		Constraint string `json:"constraint"`
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil || json.Unmarshal(raw, &input) != nil || match[1] != f.project {
		return 400, compositeGoogleError(400, "invalid org policy request"), false
	}
	name := strings.TrimPrefix(input.Constraint, "constraints/")
	if policy, ok := compositeScripted(state, "resource-manager_org-policies_describe_"+name); ok {
		return 200, policy, false
	}
	return 200, map[string]any{"constraint": input.Constraint}, false
}

// compositeScriptedRoute serves one fixed project-scoped SDK response.
func compositeScriptedRoute(key string) func(*compositeGoogleFake, *http.Request, []string, *storageFactorySDKState) (int, any, bool) {
	return func(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
		raw, ok := compositeScripted(state, key)
		if !ok || match[1] != f.project {
			return 404, compositeGoogleError(404, "not found"), false
		}
		return 200, raw, false
	}
}

// compositeCustomRoles are the custom roles the SDK fixture created.
func compositeCustomRoles(state *storageFactorySDKState) []map[string]any {
	var roles []map[string]any
	for _, role := range []map[string]any{state.HostReadRole, state.HostMetricsRole, state.EscrowRole} {
		if role != nil {
			roles = append(roles, role)
		}
	}
	return roles
}

func compositeRoles(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project || r.URL.Query().Get("pageToken") != "" {
		return 400, compositeGoogleError(400, "unexpected role list"), false
	}
	roles := compositeCustomRoles(state)
	if roles == nil {
		return 200, map[string]any{}, false
	}
	return 200, map[string]any{"roles": roles}, false
}

func compositeRole(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project {
		return 404, compositeGoogleError(404, "role not found"), false
	}
	if raw, ok := compositeScripted(state, "iam_roles_describe_"+match[2]); ok {
		return 200, raw, false
	}
	for _, role := range compositeCustomRoles(state) {
		if strings.HasSuffix(fmt.Sprint(role["name"]), "/roles/"+match[2]) {
			return 200, role, false
		}
	}
	return 404, compositeGoogleError(404, "role not found"), false
}

func compositePredefinedRole(_ *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if raw, ok := compositeScripted(state, "iam_roles_describe_roles_"+match[1]); ok {
		return 200, raw, false
	}
	return 404, compositeGoogleError(404, "role not found"), false
}

// compositeLoginProfile serves the operator's OS Login profile as the SDK
// fixture describes it; no other user has a profile.
func compositeLoginProfile(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.account {
		return 403, compositeGoogleError(403, "foreign login profile"), false
	}
	raw, status := compositeScriptedStatus(state, "compute_os-login_describe-profile")
	if status == http.StatusNotFound {
		// The SDK fixture's built-in reply when no scenario scripts one.
		raw, status = json.RawMessage(helperOutput("compute os-login describe-profile")), http.StatusOK
	}
	if status != http.StatusOK {
		return status, compositeGoogleError(status, "login profile unavailable"), false
	}
	return 200, raw, false
}

// Escrow secrets are the ones the SDK fixture created; their reads come from
// the same published describe and policy responses.
func compositeSecrets(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if (match[1] != f.project && match[1] != f.number) || r.URL.Query().Get("pageToken") != "" {
		return 400, compositeGoogleError(400, "unexpected secret list"), false
	}
	ids := make([]string, 0, len(state.EscrowSecrets))
	for id := range state.EscrowSecrets {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(ids) == 0 {
		return 200, map[string]any{}, false
	}
	secrets := make([]any, 0, len(ids))
	for _, id := range ids {
		secrets = append(secrets, state.EscrowSecrets[id])
	}
	return 200, map[string]any{"secrets": secrets}, false
}

func compositeSecret(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if (match[1] != f.project && match[1] != f.number) || state.EscrowSecrets[match[2]] == nil {
		return 404, compositeGoogleError(404, "secret not found"), false
	}
	raw, status := compositeScriptedStatus(state, "secrets_describe_"+match[2])
	if status != http.StatusOK {
		return status, compositeGoogleError(status, "secret unavailable"), false
	}
	return 200, raw, false
}

func compositeSecretPolicy(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if (match[1] != f.project && match[1] != f.number) || state.EscrowSecrets[match[2]] == nil {
		return 404, compositeGoogleError(404, "secret not found"), false
	}
	raw, status := compositeScriptedStatus(state, "secrets_get-iam-policy_"+match[2])
	if status != http.StatusOK {
		return status, compositeGoogleError(status, "secret policy unavailable"), false
	}
	return 200, raw, false
}

// compositeBackupResponse returns the resource a backup-storage creation
// recorded, or nil before that stage ran.
func compositeBackupResponse(state *storageFactorySDKState, kind string) map[string]any {
	var op struct {
		Response map[string]any `json:"response"`
	}
	if raw := state.Backup[kind]; raw == nil || json.Unmarshal(raw, &op) != nil {
		return nil
	}
	return op.Response
}

func compositeTagKeys(f *compositeGoogleFake, r *http.Request, _ []string, state *storageFactorySDKState) (int, any, bool) {
	if r.URL.Query().Get("parent") != "projects/"+f.number || r.URL.Query().Get("pageToken") != "" {
		return 400, compositeGoogleError(400, "unexpected tag key list"), false
	}
	key := compositeBackupResponse(state, "backup-tag-key")
	if key == nil {
		return 200, map[string]any{}, false
	}
	return 200, map[string]any{"tagKeys": []any{key}}, false
}

func compositeTagValues(_ *compositeGoogleFake, r *http.Request, _ []string, state *storageFactorySDKState) (int, any, bool) {
	key := compositeBackupResponse(state, "backup-tag-key")
	if key == nil || r.URL.Query().Get("parent") != key["name"] || r.URL.Query().Get("pageToken") != "" {
		return 200, map[string]any{}, false
	}
	var values []any
	for _, kind := range []string{"backup-tag-home", "backup-tag-dr"} {
		if value := compositeBackupResponse(state, kind); value != nil {
			values = append(values, value)
		}
	}
	if values == nil {
		return 200, map[string]any{}, false
	}
	return 200, map[string]any{"tagValues": values}, false
}

func compositeTagDescribe(group, collection string) func(*compositeGoogleFake, *http.Request, []string, *storageFactorySDKState) (int, any, bool) {
	return func(_ *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
		raw, status := compositeScriptedStatus(state, "resource-manager_tags_"+group+"_describe_"+collection+"_"+match[1])
		if status != http.StatusOK {
			return status, compositeGoogleError(status, "tag not found"), false
		}
		return 200, raw, false
	}
}

// compositeTagBindings serves the bindings the SDK fixture published for one
// exact parent resource.
func compositeTagBindings(_ *compositeGoogleFake, r *http.Request, _ []string, state *storageFactorySDKState) (int, any, bool) {
	parent := r.URL.Query().Get("parent")
	key := "resource-manager_tags_bindings_list"
	raw, status := compositeScriptedStatus(state, key+".parent."+backupHash([]byte("--parent="+parent)))
	if status == http.StatusNotFound {
		raw, status = compositeScriptedStatus(state, key)
	}
	var bindings []any
	if status == http.StatusNotFound {
		return 200, map[string]any{}, false
	}
	if status != http.StatusOK || json.Unmarshal(raw, &bindings) != nil {
		return 503, compositeGoogleError(503, "tag bindings unavailable"), false
	}
	if len(bindings) == 0 {
		return 200, map[string]any{}, false
	}
	return 200, map[string]any{"tagBindings": bindings}, false
}

func compositeDenyPolicies(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.number {
		return 404, compositeGoogleError(404, "attachment point not found"), false
	}
	raw, status := compositeScriptedStatus(state, "iam_policies_list")
	if status != http.StatusOK {
		return status, compositeGoogleError(status, "deny policies unavailable"), false
	}
	return 200, raw, false
}

func compositeBucketPolicy(_ *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if !state.Created[match[1]] {
		return 404, compositeGoogleError(404, "bucket not found"), false
	}
	raw, status := compositeScriptedStatus(state, "storage_buckets_get-iam-policy_gs:__"+match[1])
	if status != http.StatusOK {
		return status, compositeGoogleError(status, "bucket policy unavailable"), false
	}
	return 200, raw, false
}

// compositeAncestry converts the SDK fixture's get-ancestors rows into the
// Resource Manager v1 getAncestry response.
func compositeAncestry(f *compositeGoogleFake, _ *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if match[1] != f.project {
		return 404, compositeGoogleError(404, "project not found"), false
	}
	raw, status := compositeScriptedStatus(state, "projects_get-ancestors_"+match[1])
	var rows []struct{ ID, Type string }
	if status == http.StatusNotFound {
		rows = []struct{ ID, Type string }{{f.project, "project"}}
	} else if status != http.StatusOK || json.Unmarshal(raw, &rows) != nil {
		return 503, compositeGoogleError(503, "ancestry unavailable"), false
	}
	ancestors := make([]any, 0, len(rows))
	for _, row := range rows {
		ancestors = append(ancestors, map[string]any{"resourceId": map[string]any{"type": row.Type, "id": row.ID}})
	}
	return 200, map[string]any{"ancestor": ancestors}, false
}

func compositeSecretVersions(f *compositeGoogleFake, r *http.Request, match []string, state *storageFactorySDKState) (int, any, bool) {
	if (match[1] != f.project && match[1] != f.number) || state.EscrowSecrets[match[2]] == nil || r.URL.Query().Get("pageToken") != "" {
		return 404, compositeGoogleError(404, "secret not found"), false
	}
	// The SDK fixture publishes each list projection separately; select the
	// one whose field list matches this request's versions(...) mask.
	fields := "name,state"
	if mask := r.URL.Query().Get("fields"); strings.HasPrefix(mask, "versions(") {
		if inner, _, ok := strings.Cut(strings.TrimPrefix(mask, "versions("), ")"); ok {
			fields = inner
		}
	}
	raw, status := compositeScriptedFields(state, "secrets_versions_list_"+match[2], fields)
	if status == http.StatusNotFound {
		return 200, map[string]any{}, false
	}
	var versions []any
	if status != http.StatusOK || json.Unmarshal(raw, &versions) != nil {
		return 503, compositeGoogleError(503, "secret versions unavailable"), false
	}
	if len(versions) == 0 {
		return 200, map[string]any{}, false
	}
	return 200, map[string]any{"versions": versions}, false
}
