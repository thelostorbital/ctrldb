// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type storageFactorySDKState struct {
	Completion        *deploymentCompletionSDKState
	PricingPages      map[string]json.RawMessage
	PricingReads      int
	GrowthReadReplies map[string]json.RawMessage
	GrowthReadCounts  map[string]int
	GrowthIAM         map[string]json.RawMessage
	GrowthCredential  *growthCredentialSDKFixture
	GrowthResize      *growthResizeSDKFixture
	Teardown          *teardownSDKFixture
	FailedClose       *teardownSDKFixture
	// RestoreRelease admits a restore rehearsal's release of its own lock.
	RestoreRelease       *teardownSDKFixture
	MaintenancePower     *maintenancePowerSDKFixture
	MaintenanceDirectory string
	// MaintenanceDRJob is the DR transfer job a restart's catch-up runs once.
	MaintenanceDRJob               string
	MaintenanceCredentials         bool
	MaintenanceCertificateKeys     []string
	InspectionDirectory            string
	MaintenanceTampered            bool
	Installation                   *deploymentHostFixture
	RealClock                      bool
	HostReadRole, HostReadPolicy   map[string]any
	HostMetricsRole, MetricsPolicy map[string]any
	EscrowRole                     map[string]any
	EscrowSecrets, EscrowPolicies  map[string]map[string]any
	Backup                         map[string]json.RawMessage
	Identities                     map[string]provisionedIdentityWire
	SDK, Fault                     string
	ClockStart, WallStart          time.Time
	ClockDivisor                   int
	TransientDenied                bool
	Guard                          json.RawMessage
	Buckets                        map[string]json.RawMessage
	Created                        map[string]bool
	Owner                          map[string]any
	Lock                           map[string]any
	Policies                       map[string]map[string]any
	Network, Subnet, RestoreSubnet map[string]any
	Disks                          map[string]map[string]any
	Instance                       map[string]any
	Firewall                       map[string]any
	Address                        map[string]any
	Router                         map[string]any
	Routes                         []map[string]any
	Events                         []string
	DisabledServices               []string
	ServiceOperationReads          int
}

// lockStorageFactoryState also protects parent-side fault injection from
// concurrent SDK renewals that persist the complete synthetic provider state.
func lockStorageFactoryState(path string) (func(), error) {
	lockPath := path + ".sdk-lock"
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := os.Mkdir(lockPath, 0700); err == nil {
			return func() { _ = os.Remove(lockPath) }, nil
		} else if !os.IsExist(err) || !time.Now().Before(deadline) {
			return nil, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// readStorageFactoryState reads the shared synthetic provider state without
// taking its lock. Writers rewrite the file in place under the lock, so a read
// during a rewrite sees a truncated document (race shards o2 on c7993e7 and
// db96320); a truncated JSON object never parses, so the read is repeated.
// Readers never queue behind a fixture program that holds the lock for its
// whole run (taking the lock here timed out on GitHub's slower runners on
// 1c694db).
func readStorageFactoryState(path string) (storageFactorySDKState, error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		var state storageFactorySDKState
		raw, err := os.ReadFile(path)
		if err == nil {
			if err = json.Unmarshal(raw, &state); err == nil {
				return state, nil
			}
		}
		if os.IsNotExist(err) || !time.Now().Before(deadline) {
			return storageFactorySDKState{}, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Child of the ordinary SDK process boundary. This uses the already-built Go
// test binary rather than adding Python/jq dependencies. It simulates provider
// replies only; approval, permission parsing, admission, journals, controllers
// and original-creation custody all remain production code.
func TestStorageFactorySDKHelper(t *testing.T) {
	index := -1
	for i, v := range os.Args {
		if v == "--storage-factory-sdk" {
			index = i
			break
		}
	}
	if index < 0 {
		return
	}
	if len(os.Args) != index+8 {
		os.Exit(90)
	}
	path := os.Args[index+1]
	args := os.Args[index+2:]
	if args[0] != "-I" || args[1] != "-S" || args[2] != "-c" {
		os.Exit(91)
	}
	// The ownership actor may renew while network API work is in flight.
	// Serialize only the synthetic provider's shared state file, so child
	// processes cannot overwrite each other's independent resource updates.
	unlock, err := lockStorageFactoryState(path)
	if err != nil {
		os.Exit(98)
	}
	t.Cleanup(unlock)
	exit := func(code int) { unlock(); os.Exit(code) }
	var state storageFactorySDKState
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil {
		exit(92)
	}
	payload := []byte(args[5])
	var output any
	persist := func() {
		raw, err := json.Marshal(state)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			exit(93)
		}
	}
	if injectMaintenanceJournalFault(t, &state) {
		persist()
	}
	switch args[3] {
	case sdkRetentionStorageProgram, sdkGrowthStorageProgram, sdkRestoreStorageProgram, sdkTeardownReadProgram:
		if args[3] == sdkRestoreStorageProgram {
			var target restoreStorageTarget
			if json.Unmarshal(payload, &target) != nil || target.Kind != "object" {
				exit(95)
			}
		}
		key := backupHash([]byte(args[3])) + ":" + backupHash(payload)
		response, ok := state.GrowthReadReplies[key]
		if !ok {
			exit(95)
		}
		if state.GrowthReadCounts == nil {
			state.GrowthReadCounts = map[string]int{}
		}
		state.GrowthReadCounts[key]++
		persist()
		output = response
	case sdkServiceUsageReadProgram:
		var request serviceUsageReadTarget
		if json.Unmarshal(payload, &request) != nil || !request.valid() {
			exit(94)
		}
		reply := map[string]any{"schema": "ServiceUsageV1", "account": request.Account, "project": request.Project, "projectNumber": request.ProjectNumber}
		if request.Operation != "" {
			reply["operation"] = request.Operation
			state.ServiceOperationReads++
			reply["done"], reply["failed"] = state.ServiceOperationReads > 1, state.Fault == "network-services-failed"
		} else {
			reply["services"] = request.Services
			states := map[string]string{}
			for _, s := range request.Services {
				states[s] = "ENABLED"
				if slices.Contains(state.DisabledServices, s) {
					states[s] = "DISABLED"
				}
			}
			reply["states"] = states
		}
		persist()
		output = reply
	case serviceUsageEnableProgram:
		var request serviceUsageEnableTarget
		if json.Unmarshal(payload, &request) != nil || !request.valid() || !slices.Equal(request.Services, state.DisabledServices) {
			exit(95)
		}
		state.Events = append(state.Events, "services:"+strings.Join(request.Services, ","))
		if state.Fault != "network-services-failed" {
			state.DisabledServices = nil
		}
		persist()
		output = map[string]any{"name": "operations/acf.p2-1072-synthetic", "metadata": map[string]any{}}
		if state.Fault == "network-services-uncertain" {
			encoded, _ := json.Marshal(output)
			_, _ = os.Stdout.Write(encoded)
			exit(23)
		}
	case sdkPricingCatalogProgram:
		var request sdkPricingCatalogTarget
		if json.Unmarshal(payload, &request) != nil || request.Account != "operator@example.invalid" || request.Project != "example-project" || request.PageToken != "" || state.PricingPages[request.Service] == nil {
			exit(94)
		}
		state.PricingReads++
		persist()
		if state.Fault == "price-read-failed" {
			exit(23)
		}
		output = state.PricingPages[request.Service]

	case instancePowerIDProgram:
		output = maintenancePowerSDKReply(t, &state, payload)
		persist()
		if state.Fault == "maintenance-power-uncertain" {
			encoded, _ := json.Marshal(output)
			_, _ = os.Stdout.Write(encoded)
			exit(23)
		}
	case diskResizeProgram:
		output = growthControllerResizeReply(t, &state, payload)
		persist()
		if state.Fault == "growth-resize-uncertain" {
			exit(23)
		}
	case osloginCertificateProgram:
		if state.MaintenanceCredentials {
			output = maintenanceCertificateSDKReply(t, &state, payload)
		} else if state.GrowthCredential != nil {
			output = growthControllerCertificateReply(t, &state, payload)
		} else {
			output = hostInstallCertificateReply(t, &state, payload)
		}
		persist()
		if (state.Fault == "maintenance-recovery-certificate-uncertain" && slices.Contains(state.Events, "maintenance-recovery-certificate")) || state.Fault == "network-instance-access-install-certificate-uncertain" || state.Fault == "growth-certificate-uncertain" || (state.Fault == "network-instance-access-install-readback-certificate-uncertain" && slices.Contains(state.Events, "host-readback-certificate")) {
			encoded, _ := json.Marshal(output)
			_, _ = os.Stdout.Write(encoded)
			exit(23)
		}
	case sdkIdentitySnapshotProgram:
		var request sdkIdentitySnapshotTarget
		if json.Unmarshal(payload, &request) != nil {
			exit(94)
		}
		output = json.RawMessage(identitySnapshotFixture)
		if request.Guard != nil {
			output = map[string]any{"identity": output, "guard": state.Guard}
		}
	case sdkProjectIAMProgram:
		var request ProjectIAMRequest
		if json.Unmarshal(payload, &request) != nil {
			exit(94)
		}
		output = json.RawMessage(strings.Replace(projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED"), "compute.networks.create", request.Permission, 1))
	case sdkBucketNameInventoryProgram:
		var request bucketNameInventoryTarget
		if json.Unmarshal(payload, &request) != nil || state.Created[request.Name] {
			exit(95)
		}
		output = map[string]any{"schema": "BucketNameInventoryV1", "account": request.Account, "project": request.Project, "projectNumber": request.ProjectNumber, "name": request.Name, "live": []any{}, "softDeleted": []any{}}
	case controlBucketInsertProgram:
		var request sdkControlBucketInsertTarget
		var body provisionedControlBucketBody
		if json.Unmarshal(payload, &request) != nil || json.Unmarshal(request.Body, &body) != nil || state.Created[body.Name] || state.Buckets[body.Name] == nil {
			exit(95)
		}
		if state.RealClock {
			var bucket map[string]any
			if json.Unmarshal(state.Buckets[body.Name], &bucket) != nil {
				exit(95)
			}
			now := gcsTimestamp(state.now())
			bucket["timeCreated"], bucket["updated"] = now, now
			bucket["softDeletePolicy"].(map[string]any)["effectiveTime"] = now
			state.Buckets[body.Name], _ = json.Marshal(bucket)
			scriptResponse(t, state.SDK, "storage_buckets_describe_gs:__"+body.Name, string(state.Buckets[body.Name]), 0)
		}
		state.Created[body.Name] = true
		state.Events = append(state.Events, "bucket:"+body.Name)
		persist()
		output = state.Buckets[body.Name]
		if state.Fault == "uncertain-control" && len(state.Created) == 2 {
			_, _ = os.Stdout.Write(output.(json.RawMessage))
			exit(23)
		}
	case sdkIAMContextProgram:
		if response, ok := state.GrowthIAM[backupHash(payload)]; ok {
			output = response
			break
		}
		var request sdkIAMContextTarget
		if json.Unmarshal(payload, &request) != nil {
			exit(94)
		}
		overall, allow := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED"
		if strings.HasPrefix(state.Fault, "preflight-denied-") && request.Probe.Permission == "iam.denypolicies."+strings.TrimPrefix(state.Fault, "preflight-denied-") {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		if state.Fault == "preflight-unknown" && request.Probe.Permission == "iam.denypolicies.create" {
			overall, allow = "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_UNKNOWN_INFO"
		}
		if state.Fault == "preflight-unavailable" && request.Probe.Permission == "iam.denypolicies.create" {
			exit(23)
		}
		if state.Fault == "network-instance-access-denied" && request.Probe.Permission == "resourcemanager.projects.setIamPolicy" {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		if state.Fault == "network-firewall-denied" && request.Probe.Permission == "compute.firewalls.create" {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		if state.Fault == "network-identity-denied" && request.Probe.Permission == "iam.serviceAccounts.create" {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		if state.Fault == "policy-permission" && request.Probe.Permission == "storage.objects.create" && strings.Contains(request.Probe.ResourceName, "/objects/policy/") {
			overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
		}
		output = json.RawMessage(iamContextFixture(t, request, overall, allow, "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"))
	case sdkBackupDenyAccessProgram:
		var request sdkBackupDenyAccessTarget
		if json.Unmarshal(payload, &request) != nil || !request.valid() {
			exit(94)
		}
		response, ok := state.GrowthIAM[backupHash(payload)]
		if !ok {
			exit(94)
		}
		output = response
	case sdkControlDeletePermissionProgram:
		var request sdkControlDeletePermissionTarget
		if json.Unmarshal(payload, &request) != nil || !request.valid() || !state.Created[request.Bucket] {
			exit(94)
		}
		output = json.RawMessage(controlDeletePermissionFixture(t, request))
	case sdkIAMContextBatchProgram:
		var request sdkIAMContextBatchTarget
		if json.Unmarshal(payload, &request) != nil {
			exit(94)
		}
		rows := []json.RawMessage{}
		for _, probe := range request.Probes {
			overall, allow, deny := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED"
			if probe.Permission == "storage.buckets.delete" || probe.Permission == "resourcemanager.projects.delete" {
				overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
			}
			if (state.Fault == "owner-permission" || (state.Fault == "policy-permission" && strings.Contains(probe.ResourceName, "/objects/policy/"))) && probe.Permission == "storage.objects.create" {
				overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
			}
			if probe.StepID == "host-read-binding" && strings.HasPrefix(probe.Permission, "storage.") {
				if probe.FullResourceName != "//storage.googleapis.com/"+strings.Split(probe.ResourceName, "/objects/")[0] || !strings.HasSuffix(probe.Principal, ".iam.gserviceaccount.com") {
					t.Fatal("host control read probe identity")
				}
				state.Events = append(state.Events, "host-control-read:"+probe.Permission)
				persist()
				if state.Fault == "network-instance-access-bucket-denied" && probe.Permission == "storage.buckets.get" {
					overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				}
			}
			// IAM evaluation of the new control bucket lags once, then grants.
			if state.Fault == "ownership-transient" && !state.TransientDenied && probe.Permission == "storage.objects.create" && strings.Contains(probe.ResourceName, "/objects/locks/") {
				overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				state.TransientDenied = true
				persist()
			}
			if state.Fault == "network-instance-denied" && probe.Permission == "compute.instances.setServiceAccount" {
				overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
			}
			if state.Fault == "network-instance-access-install-denied" && probe.Permission == "compute.instances.osAdminLogin" {
				overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				state.Events = append(state.Events, "installer-login-denied")
				persist()
			}
			rows = append(rows, json.RawMessage(iamContextFixture(t, sdkIAMContextTarget{Account: request.Account, Project: request.Project, ProjectNumber: request.ProjectNumber, Probe: probe}, overall, allow, deny, "PAB_ACCESS_STATE_ALLOWED")))
		}
		output = rows
	case deploymentLockInsertProgram:
		var request sdkDeploymentLockInsertTarget
		if json.Unmarshal(payload, &request) != nil || !state.Created[request.Bucket] {
			exit(95)
		}
		isLock := strings.HasPrefix(request.Object, "locks/")
		isPolicy := strings.HasPrefix(request.Object, "policy/")
		if isPolicy && (request.ExpectedGeneration != 0 || state.Policies[request.Object] != nil) {
			exit(95)
		}
		if !isLock && !isPolicy && (state.Owner != nil || request.ExpectedGeneration != 0) {
			exit(95)
		}
		previous := uint64(0)
		if isLock && state.Lock != nil {
			previous, err = strconv.ParseUint(state.Lock["generation"].(string), 10, 64)
			if err != nil {
				exit(95)
			}
		}
		if isLock && request.ExpectedGeneration != previous {
			exit(95)
		}
		var checksum struct {
			CRC string `json:"crc32c"`
		}
		_ = json.Unmarshal(payload, &checksum)
		generation := "124"
		event := "owner"
		created := fixedClock()
		if isLock {
			generation = "125"
			event = "lock"
			if previous != 0 {
				generation = strconv.FormatUint(previous+1, 10)
				event = "renew"
			}
			record, err := control.ParseLockRecordV2(request.Content)
			if err != nil {
				exit(95)
			}
			if record.State == control.LockStateReleased && state.RestoreRelease != nil && previous != 0 {
				restoreReleaseCheck(t, &state, request, record)
				event = "restore-release"
			} else if record.State == control.LockStateReleased && state.FailedClose != nil && previous != 0 {
				failedCloseReleaseCheck(t, &state, request, record)
				event = "failed-close-release"
			} else if record.State == control.LockStateReleased && state.Teardown != nil && previous != 0 {
				teardownControllerReleaseCheck(t, &state, request, record)
				event = "teardown-release"
			} else if record.State == control.LockStateReleased && state.InspectionDirectory != "" && previous != 0 {
				inspectionControllerReleaseCheck(t, &state, request, record)
				event = "inspection-release"
			} else if record.State == control.LockStateReleased && state.MaintenanceDirectory != "" && previous != 0 {
				maintenanceControllerReleaseCheck(t, &state, request, record)
				event = "maintenance-release"
			} else if record.State == control.LockStateReleased && state.GrowthResize != nil && previous != 0 {
				growthControllerReleaseCheck(t, &state, request, record)
				event = "growth-release"
			} else if record.State == control.LockStateReleased && state.Completion != nil && previous != 0 {
				completionReleaseCheck(t, &state, request, record)
				event = "provision-release"
			} else if record.State == control.LockStateHeld {
				created = *record.HeartbeatAt
			} else {
				exit(95)
			}
			if state.RealClock || !state.WallStart.IsZero() {
				created = state.now()
			}
		}
		if isPolicy {
			generation = strconv.Itoa(201 + len(state.Policies))
			event = "policy:" + request.Object
		}
		if state.RealClock || !state.WallStart.IsZero() {
			created = state.now()
		}
		metadata := map[string]any{"bucket": request.Bucket, "name": request.Object, "generation": generation, "metageneration": "1", "size": strconv.Itoa(len(request.Content)), "crc32c": checksum.CRC, "timeCreated": gcsTimestamp(created), "contentType": "application/json"}
		if isLock {
			growthControllerRetainLock(t, &state, metadata)
			state.Lock = metadata
		} else if isPolicy {
			if state.Policies == nil {
				state.Policies = map[string]map[string]any{}
			}
			state.Policies[request.Object] = metadata
		} else {
			state.Owner = metadata
		}
		state.Events = append(state.Events, event)
		persist()
		output = metadata
		pinned := objectURL(request.Bucket, request.Object) + "#" + generation
		scriptResponse(t, state.SDK, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(request.Content), 0)
		if (isPolicy && state.Fault == "policy-uncertain") || (event == "maintenance-release" && state.Fault == "maintenance-release-uncertain") || (event == "inspection-release" && state.Fault == "inspection-release-uncertain") {
			raw, _ := json.Marshal(metadata)
			_, _ = os.Stdout.Write(raw)
			exit(23)
		}
	case sdkRecordReadProgram:
		var request sdkRecordReadTarget
		if json.Unmarshal(payload, &request) != nil {
			exit(94)
		}
		metadata := state.Owner
		if strings.HasPrefix(request.Object, "locks/") {
			metadata = state.Lock
		} else if strings.HasPrefix(request.Object, "policy/") {
			metadata = state.Policies[request.Object]
		}
		if metadata == nil {
			output = []any{}
			break
		}
		if metadata["bucket"] != request.Bucket || metadata["name"] != request.Object {
			exit(95)
		}
		row := map[string]any{}
		for k, v := range metadata {
			row[k] = v
		}
		row["crc32c_hash"] = row["crc32c"]
		delete(row, "crc32c")
		delete(row, "contentType")
		output = []any{row}
	default:
		var handled bool
		output, handled = completionSDKReply(t, &state, args[3], payload, persist)
		if !handled {
			output, handled = privateNetworkSDKReply(t, &state, args[3], payload, persist, exit)
		}
		if !handled {
			exit(96)
		}
	}
	encoded, err := json.Marshal(output)
	if err != nil {
		exit(97)
	}
	_, _ = os.Stdout.Write(encoded)
	exit(0)
}

func TestApprovedStorageFactoryRejectsMissingBackupPermissionsBeforeMutation(t *testing.T) {
	runApprovedStorageFactory(t, nil, []string{"preflight-denied-create", "preflight-denied-get", "preflight-denied-list", "preflight-unknown", "preflight-unavailable"})
}

func TestApprovedStorageFactoryRunsConcreteGateThroughSDK(t *testing.T) {
	runApprovedStorageFactory(t, nil, []string{"none", "custody-tamper", "ownership", "network", "network-denied", "network-uncertain", "network-subnet-denied", "network-subnet-uncertain", "network-restore-denied", "network-restore-uncertain", "network-restore-primary-drift", "network-instance-access", "network-instance-access-denied", "network-instance-access-uncertain", "network-instance-access-role-drift", "network-instance-access-bucket-denied", "network-instance", "network-instance-denied", "network-instance-uncertain", "network-instance-replaced", "network-instance-foreign-disk", "network-instance-nat-overrun", "network-disks", "network-disks-denied", "network-disks-uncertain", "network-disks-replaced", "network-disks-operation-drift", "network-firewall", "network-firewall-denied", "network-firewall-uncertain", "network-firewall-replaced", "network-firewall-broad", "network-identities", "network-identity-denied", "network-identity-uncertain", "network-identity-replaced", "network-identity-keys", "network-services", "network-services-uncertain", "network-services-failed", "network-address-denied", "network-address-uncertain", "network-address-replaced", "network-egress", "network-egress-denied", "network-egress-uncertain", "network-egress-replaced", "policy", "policy-admission", "policy-permission", "policy-uncertain", "owner-permission", "uncertain-control", "ownership-transient"})
}
func runApprovedStorageFactory(t *testing.T, artifacts *deploymentHostFixture, faults []string) {
	runApprovedStorageFactoryWithApply(t, artifacts, faults, nil)
}

// deploymentApplySDKFixture supplies reviewed inputs and synthetic provider state;
// a public apply test owns the controller call instead of invoking stages directly.
type deploymentApplySDKFixture struct {
	Client  *ReadClient
	Plan    provision.Plan
	Options DeploymentApplyOptions
	State   storageFactorySDKState
	Path    string
}

func runApprovedStorageFactoryWithApply(t *testing.T, artifacts *deploymentHostFixture, faults []string, apply func(*testing.T, deploymentApplySDKFixture)) {
	runApprovedStorageFactoryWithNetwork(t, artifacts, faults, apply, nil)
}

// A network observer test obtains actual controller custody before selecting its read adapter.
func runApprovedStorageFactoryWithNetwork(t *testing.T, artifacts *deploymentHostFixture, faults []string, apply func(*testing.T, deploymentApplySDKFixture), owned func(*testing.T, *approvedDeploymentOwnership, *storageFactorySDKState, string)) {
	// The VM's first-boot script pins the reviewed bootstrap, so every plan
	// carries a release review; the synthetic one pins testBootstrapExecutable.
	executor := testBootstrapReview()
	if artifacts != nil {
		executor = &artifacts.Review
	}
	p, parts, _, at := deploymentCostPartsFixtureConfigured(t, true, executor, 2592000)
	if artifacts != nil {
		if _, err := p.HostBootstrap(at); err != nil {
			t.Fatal("host fixture plan", err)
		}
	}
	cost, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := p.Review(at)
	guard := deletionGuardFixture(t)
	a, err := control.PrepareDeploymentStorageApproval(p, "op-1111111111111111", r.Account, r.Project, r.DocumentSHA256, cost, backupHash(cost), control.DeploymentStorageConsent{GuardPolicy: guard.Original, GuardSHA256: backupHash(guard.Original), RetainBootstrapBuckets: true, TrustGuardAdministrators: true}, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _, wire := deploymentControlAccessFixture(t)
			c.clock = func() time.Time { return at }
			if artifacts != nil {
				c.clock = time.Now
			}
			scriptResponse(t, sdk, "compute_project-info_describe", projectBootFixture, 0)
			scriptResponse(t, sdk, "compute_project-zonal-metadata_describe", `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"}`, 0)

			scriptResponse(t, sdk, "compute_firewall-rules_list", "[]", 0)
			scriptResponse(t, sdk, "compute_routers_list", "[]", 0)
			scriptResponse(t, sdk, "compute_addresses_list", "[]", 0)
			scriptResponse(t, sdk, "compute_disks_list", "[]", 0)
			scriptResponse(t, sdk, "compute_instances_list", "[]", 0)
			scriptResponse(t, sdk, "compute_machine-types_list", `[{"name":"e2-standard-2","zone":"us-central1-a","guestCpus":2,"memoryMb":8192,"isSharedCpu":false,"selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-standard-2"}]`, 0)
			scriptResponse(t, sdk, "compute_operations_list", "[]", 0)
			scriptResponse(t, sdk, "compute_networks_list", "[]", 0)
			scriptResponse(t, sdk, "compute_networks_subnets_list", "[]", 0)
			c.evidenceTTL = 2 * time.Minute
			if providerLatency() > 0 || os.Getenv("CTRLDB_TEST_POLICY_PROVIDER_LATENCY") != "" || os.Getenv("CTRLDB_TEST_INSTANCE_PROVIDER_LATENCY") != "" {
				// The live CLI's evidence and price-quote lifetimes.
				c.evidenceTTL = observation.MaxEvidenceLifetime
				c.pricingTTL = observation.MaxPricingEvidenceLifetime
			}
			state := storageFactorySDKState{PricingPages: refreshedCostPages(t, parts), Installation: artifacts, RealClock: artifacts != nil, SDK: sdk, Fault: fault, Guard: guard.Original, Buckets: map[string]json.RawMessage{}, Created: map[string]bool{}}
			if strings.HasPrefix(fault, "network-services") {
				state.DisabledServices = []string{"monitoring.googleapis.com", "storagetransfer.googleapis.com"}
			}
			audit, _ := p.AuditBucketRequest(at)
			bucket, _ := p.ControlBucketRequest(at)
			names := []string{}
			for i, bodyRaw := range []json.RawMessage{audit.Body, bucket.Body} {
				var body provisionedControlBucketBody
				if json.Unmarshal(bodyRaw, &body) != nil {
					t.Fatal("body")
				}
				names = append(names, body.Name)
				wire["name"], wire["labels"], wire["generation"], wire["metageneration"] = body.Name, body.Labels, strconv.Itoa(123456789+i), "1"
				wire["timeCreated"], wire["updated"] = gcsTimestamp(at), gcsTimestamp(at)
				wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": body.SoftDeletePolicy.RetentionDurationSeconds, "effectiveTime": gcsTimestamp(at)}
				state.Buckets[body.Name] = marshalAuditCustody(t, wire)
				scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+body.Name, string(state.Buckets[body.Name]), 0)
			}
			scriptResponse(t, sdk, "iam_service-accounts_list", `[{"email":"123456789-compute@developer.gserviceaccount.com","projectId":"example-project","uniqueId":"123456789"}]`, 0)
			scriptResponse(t, sdk, "iam_policies_get_"+guard.PolicyID, string(guard.Original), 0)
			scriptResponse(t, sdk, "services_list", `[{"config":{"name":"storage.googleapis.com"},"state":"ENABLED"},{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`, 0)
			path := filepath.Join(t.TempDir(), "provider.json")
			if os.WriteFile(path, marshalAuditCustody(t, state), 0600) != nil {
				t.Fatal("state")
			}
			installStorageFactorySDK(t, c, sdk, path)
			// Production always selects explicit ADC: migrated operations use
			// their Go clients against the same synthetic provider state.
			attachCompositeGoogle(t, c, path, a.Scope().Account, a.Scope().Project)
			local, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if os.Chmod(local, 0700) != nil {
				t.Fatal("mode")
			}
			directory, err := control.NewStateDirectory(local)
			if err != nil {
				t.Fatal(err)
			}
			keepStateDirectory(t, local)
			holder := control.BootstrapHolderV1{Account: r.Account, WorkstationID: "ws-" + strings.Repeat("a", 32), Hostname: "example-host", PID: 123, SessionID: strings.Repeat("b", 32)}
			if apply != nil {
				if artifacts == nil {
					t.Fatal("public apply requires host artifacts")
				}
				signer, signerPin := enrollmentSignerFixture(t)
				apply(t, deploymentApplySDKFixture{Client: c, Plan: p, State: state, Path: path, Options: DeploymentApplyOptions{Approval: a, Cost: parts, Seconds: 2592000, Directory: directory, Holder: holder, Version: "0.1.1", Executable: artifacts.Executable, Archive: artifacts.Archive, Key: artifacts.Key, Runtime: runtimeFixturePayload{}, ControllerKey: signer, ControllerKeySHA256: signerPin}})
				return
			}
			// Delay the execution boundary, not the unrelated plan fixture builders.
			if fault == "policy" && os.Getenv("CTRLDB_TEST_POLICY_PROVIDER_LATENCY") != "" {
				latency, err := time.ParseDuration(os.Getenv("CTRLDB_TEST_POLICY_PROVIDER_LATENCY"))
				if err != nil || latency <= 0 || artifacts == nil {
					t.Fatal("policy latency requires positive delay and real clock")
				}
				setProviderLatency(t, latency)
			}
			value, err := createApprovedDeploymentStorage(context.Background(), c, a, parts, 2592000, directory, holder)
			raw, readErr := os.ReadFile(path)
			if readErr != nil || json.Unmarshal(raw, &state) != nil {
				t.Fatal("read state")
			}
			want := []string{"bucket:" + names[0], "owner", "bucket:" + names[1]}
			if strings.HasPrefix(fault, "preflight-") {
				if !errors.Is(err, errDeploymentBackupPermissions) || len(state.Events) != 0 || len(state.Created) != 0 {
					t.Fatal("preflight must reject before any cloud mutation", err, state.Events, state.Created)
				}
				return
			}
			if fault == "owner-permission" {
				want = want[:1]
			}
			if fmt.Sprint(state.Events) != fmt.Sprint(want) {
				t.Fatal("provider events", state.Events, "error", err)
			}
			if fault == "none" || fault == "custody-tamper" || strings.HasPrefix(fault, "ownership") || strings.HasPrefix(fault, "policy") || strings.HasPrefix(fault, "network") {
				if err != nil {
					t.Fatal("factory", err)
				}
				original, e := controlSubmissionFromCreation(value.JSON(), a, c.clock().UTC())
				if e != nil || original.original.Generation != 123456790 {
					t.Fatal("custody", e)
				}
				if strings.HasPrefix(fault, "ownership") || strings.HasPrefix(fault, "policy") || strings.HasPrefix(fault, "network") {
					// The original acquisition and binding share provider time. Provider
					// fixture clock advances slowly to keep the separate observation
					// window live while waiting for the real automatic ticker.
					start := time.Now().UTC()
					state.ClockStart, state.WallStart = at, start
					if fault == "ownership" {
						// Waiting for an automatic renewal, which is due a full
						// reuse bound after the last, needs provider time at
						// wall speed.
						state.ClockDivisor = 1
					}
					if err := os.WriteFile(path, marshalAuditCustody(t, state), 0600); err != nil {
						t.Fatal(err)
					}
					divisor := state.clockDivisor()
					c.clock = func() time.Time { return at.Add(time.Since(start) / divisor) }
					if artifacts != nil {
						state.ClockStart = start
						c.clock = time.Now
						if err := os.WriteFile(path, marshalAuditCustody(t, state), 0600); err != nil {
							t.Fatal(err)
						}
					}
					if fault == "ownership-transient" {
						saved := acquisitionAccessRetryDelay
						acquisitionAccessRetryDelay = 50 * time.Millisecond
						defer func() { acquisitionAccessRetryDelay = saved }()
					}
					ownership, err := acquireApprovedStorageOwnership(context.Background(), value, holder, "0.1.1")
					if err != nil {
						t.Fatal("ownership factory", err)
					}
					if fault == "ownership-transient" {
						// One refused read-only observation, then acquisition.
						raw, err := os.ReadFile(path)
						if err != nil || json.Unmarshal(raw, &state) != nil || !state.TransientDenied || !slices.Contains(state.Events, "lock") {
							t.Fatal("transient access not re-observed", state.Events)
						}
						if err := ownership.manager.Stop(context.Background()); err != nil {
							t.Fatal(err)
						}
						return
					}
					manager, binding := ownership.manager, ownership.binding
					defer func() {
						if err := manager.Stop(context.Background()); err != nil {
							t.Error("stop", err)
						}
					}()
					if strings.HasPrefix(fault, "network") {
						if fault == "network-instance-access-install" {
							// Expire the initial quote only after storage and ownership
							// admission. Setup speed must not determine this boundary.
							time.Sleep(time.Until(at.Add(time.Minute + time.Millisecond)))
						}
						if owned != nil {
							owned(t, ownership, &state, path)
						} else {
							verifyPrivateNetworkFactory(t, ownership, &state, path, fault)
						}
						if fault == "network-instance-access-install" {
							raw, err := os.ReadFile(path)
							if err != nil || json.Unmarshal(raw, &state) != nil {
								t.Fatal("refresh provider evidence")
							}
							if state.PricingReads == 0 || value.gate.priceSequence == 0 || !time.Now().After(at.Add(time.Minute)) {
								t.Fatal("successful host installation did not reobserve expired initial pricing")
							}
						}
						return
					}
					if strings.HasPrefix(fault, "policy") {
						if fault == "policy" || fault == "policy-admission" {
							evidence, err := binding.Observe(context.Background())
							if err != nil {
								t.Fatal("policy ownership", err)
							}
							var forecast struct{ SubtotalMicros int64 }
							if json.Unmarshal(cost, &forecast) != nil {
								t.Fatal("forecast")
							}
							admission, admittedUntil, err := ownership.RevalidatePolicySeeds(context.Background(), a, evidence, forecast.SubtotalMicros, nil)
							if err != nil || !admittedUntil.After(evidence.ValidUntil()) || admittedUntil.After(value.gate.until) || admittedUntil.After(a.ValidUntil()) {
								t.Fatal("cost admission and ownership lifetimes confused", err)
							}
							var saved struct {
								ReviewSHA256, OwnershipSHA256 string
								Ownership                     json.RawMessage
							}
							if len(admission) > 128<<10 || json.Unmarshal(admission, &saved) != nil || saved.ReviewSHA256 != backupHash(value.gate.journal.records["review"].data) || saved.OwnershipSHA256 != backupHash(saved.Ownership) {
								t.Fatal("admission lost durable review or original ownership evidence")
							}
							// Admission records the current observation it took after the
							// custody refresh: the caller's proof, or (at live latency) a
							// newer verified renewal of the same acquisition.
							var recorded struct {
								Record     json.RawMessage `json:"record"`
								ObservedAt time.Time       `json:"observedAt"`
							}
							current, parseErr := control.ParseLockRecordV2(nil)
							if json.Unmarshal(saved.Ownership, &recorded) == nil {
								current, parseErr = control.ParseLockRecordV2(recorded.Record)
							}
							if saved.OwnershipSHA256 == evidence.SHA256() {
								if !bytes.Equal(saved.Ownership, evidence.JSON()) {
									t.Fatal("admission changed the caller's ownership evidence")
								}
							} else if parseErr != nil || current.AcquisitionID != evidence.Record().AcquisitionID || !recorded.ObservedAt.After(evidence.ObservedAt()) {
								t.Fatal("admission recorded ownership other than a newer proof of the same acquisition", parseErr)
							}
							// At live latency the admission above can outlast the caller's
							// two-minute proof; each check starts from a current one.
							if evidence, err = binding.Observe(context.Background()); err != nil {
								t.Fatal("policy ownership", err)
							}
							var admissionStage string
							if _, _, err := ownership.RevalidatePolicySeeds(context.Background(), a, evidence, -1, func(stage string) { admissionStage = stage }); err == nil || admissionStage != "cost ceiling" {
								t.Fatal("unapproved seed estimate admitted or diagnostic lost", admissionStage)
							}
							if _, _, err := ownership.RevalidatePolicySeeds(context.Background(), a, control.OwnershipEvidence{}, 0, nil); err == nil {
								t.Fatal("missing ownership admitted")
							}
						}
						if fault == "policy-admission" {
							return
						}
						outcomes, seedErr := ownership.createPolicySeeds(context.Background())
						if (seedErr == nil) != (fault == "policy") {
							raw, _ := os.ReadFile(path)
							_ = json.Unmarshal(raw, &state)
							entries, _ := os.ReadDir(local)
							var journals []string
							for _, entry := range entries {
								journals = append(journals, entry.Name())
							}
							t.Fatal("policy result", seedErr, "events", state.Events, "journals", journals)
						}
						if fault == "policy" && len(outcomes) != 2 {
							t.Fatal("missing policy outcomes")
						}
						if fault == "policy-uncertain" {
							var response interface{ OriginalResponse() []byte }
							if !errors.As(seedErr, &response) || len(response.OriginalResponse()) == 0 {
								t.Fatal("lost uncertain policy response")
							}
						}
						if err := manager.Stop(context.Background()); err != nil {
							t.Fatal("stop after policy", err)
						}
						raw, err := os.ReadFile(path)
						if err != nil || json.Unmarshal(raw, &state) != nil {
							t.Fatal("policy provider state")
						}
						count := 2
						if fault == "policy-permission" {
							count = 0
						}
						if fault == "policy-uncertain" {
							count = 1
						}
						if len(state.Policies) != count {
							t.Fatal("policy writes", state.Events)
						}
						for _, result := range outcomes {
							meta := state.Policies[result.Name.String()]
							if meta == nil || meta["generation"] != strconv.FormatUint(uint64(result.Descriptor.Generation), 10) {
								t.Fatal("original policy generation lost")
							}
						}
						before := fmt.Sprint(state.Events)
						if _, err := ownership.createPolicySeeds(context.Background()); err == nil {
							t.Fatal("policy replay")
						}
						raw, err = os.ReadFile(path)
						if err != nil || json.Unmarshal(raw, &state) != nil || before != fmt.Sprint(state.Events) {
							t.Fatal("policy replay wrote")
						}
						return
					}
					first, _, _, err := manager.Snapshot(context.Background())
					if err != nil || first.Record.Client.HeartbeatSequence < 2 {
						t.Fatal("bound renewal", err)
					}
					// Quote expiry cannot prevent maintenance of the original live lease.
					value.gate.mu.Lock()
					value.gate.until = at.Add(-time.Nanosecond)
					value.gate.mu.Unlock()
					// The next automatic renewal is due once the newest one is no
					// longer reusable, checked on heartbeat ticks: at most one reuse
					// bound plus one tick after the snapshot above (taken right after
					// a renewal), plus the renewal's own provider round trip.
					deadline := time.Now().Add(control.OwnershipEvidenceReuse + control.BootstrapHeartbeatInterval + 10*time.Second)
					var renewed control.BootstrapLockHandleV2
					for time.Now().Before(deadline) {
						renewed, _, _, err = manager.Snapshot(context.Background())
						if err != nil {
							t.Fatal("automatic heartbeat", err)
						}
						if renewed.Record.Client.HeartbeatSequence > first.Record.Client.HeartbeatSequence {
							break
						}
						time.Sleep(100 * time.Millisecond)
					}
					if renewed.Record.Client.HeartbeatSequence <= first.Record.Client.HeartbeatSequence || renewed.Record.AcquisitionID != first.Record.AcquisitionID || renewed.Descriptor.Generation <= first.Descriptor.Generation {
						t.Fatal("automatic renewal missing or changed acquisition")
					}
					evidence, err := binding.Observe(context.Background())
					if err != nil || evidence.Record().AcquisitionID != first.Record.AcquisitionID {
						t.Fatal("continuous observation", err)
					}
					// A provider-side guard mismatch must poison continuity. It cannot
					// trigger a new acquisition, retry, release or resource mutation.
					// This assertion forces the next renewal through the full gate.
					// Let an already-running custody refresh finish first, so it
					// cannot reinstall pre-tamper evidence after forced expiry.
					ownership.store.mu.Lock()
					ownership.store.refreshes = false
					ownership.store.mu.Unlock()
					refreshBy := time.Now().Add(c.evidenceTTL)
					for {
						ownership.store.mu.Lock()
						if !ownership.store.refreshing {
							break // Keep the store locked through tamper and expiry.
						}
						ownership.store.mu.Unlock()
						if time.Now().After(refreshBy) {
							t.Fatal("custody refresh did not finish before guard injection")
						}
						time.Sleep(10 * time.Millisecond)
					}
					var writesBeforeLoss []string
					func() {
						defer ownership.store.mu.Unlock()
						unlock, err := lockStorageFactoryState(path)
						if err != nil {
							t.Fatal(err)
						}
						defer unlock()
						raw, err := os.ReadFile(path)
						if err != nil || json.Unmarshal(raw, &state) != nil {
							t.Fatal("guard fixture")
						}
						writesBeforeLoss = append([]string(nil), state.Events...)
						state.Guard = json.RawMessage(`{"invalid":"guard"}`)
						if err := os.WriteFile(path, marshalAuditCustody(t, state), 0600); err != nil {
							t.Fatal(err)
						}
						ownership.store.custodyUntil = time.Time{}
					}()
					// Observations reuse the newest renewal for OwnershipEvidenceReuse,
					// and renewals read only the lock object inside the last full
					// gate's custody (owner decisions 2026-10-12/13), so the loss is
					// noticed at the next full gate. Custody reuse ended above; the
					// next renewal, due within the reuse bound, must refuse.
					lostBy := time.Now().Add(2 * control.OwnershipEvidenceReuse)
					for {
						if _, err := binding.Observe(context.Background()); err != nil {
							break
						}
						if time.Now().After(lostBy) {
							t.Fatal("lost guard accepted")
						}
						time.Sleep(time.Second)
					}
					if _, err := binding.Observe(context.Background()); err == nil {
						t.Fatal("lost guard accepted after refusal")
					}
					if err := manager.Stop(context.Background()); err != nil {
						t.Fatal(err)
					}
					raw, err = os.ReadFile(path)
					if err != nil || json.Unmarshal(raw, &state) != nil {
						t.Fatal("final state")
					}
					// The acquisition, the bound renewal and the automatic renewal.
					if fmt.Sprint(state.Events) != fmt.Sprint(writesBeforeLoss) || len(state.Events) < len(want)+3 || fmt.Sprint(state.Events[:len(want)+1]) != fmt.Sprint(append(want, "lock")) {
						t.Fatal("unexpected writes", state.Events)
					}
					for _, event := range state.Events[len(want)+1:] {
						if event != "renew" {
							t.Fatal("unplanned write", event)
						}
					}
					return
				}
				store, gate, e := newApprovedDeploymentLockStore(value)
				if e != nil {
					t.Fatal("lock factory", e)
				}
				if fault == "custody-tamper" {
					creation := value.gate.journal.records["creation"].data
					if e := os.WriteFile(value.gate.journal.path("creation"), append(bytes.Clone(creation), ' '), 0600); e != nil {
						t.Fatal(e)
					}
					if _, _, e := gate.RevalidateDeploymentOwnership(context.Background(), a); e == nil {
						t.Fatal("cached original descriptor bypassed changed creation journal")
					}
					raw, e := os.ReadFile(path)
					if e != nil || json.Unmarshal(raw, &state) != nil || fmt.Sprint(state.Events) != fmt.Sprint(want) {
						t.Fatal("changed custody reached mutation")
					}
					return
				}
				if _, _, e := gate.RevalidateDeploymentOwnership(context.Background(), a); e != nil {
					t.Fatal("ownership admission", e)
				}
				if _, e := store.ReadExact(context.Background()); !errors.Is(e, control.ErrObjectNotFound) {
					t.Fatal("initial lock absence", e)
				}
				held, e := store.CreateHeld(context.Background(), approvedStoreRecord(t, a, at))
				if e != nil {
					t.Fatal("lock acquisition", e)
				}
				if held.Descriptor.Generation != 125 {
					t.Fatal("lock generation")
				}
				// Expire only the admission's price deadline. A verified owned
				// lock read must still check current identity/guard/permissions.
				value.gate.until = at.Add(-time.Nanosecond)
				observed, e := store.ReadExact(context.Background())
				if e != nil || observed.Descriptor != held.Descriptor {
					t.Fatal("owned read after cost deadline", e)
				}
				// Releasing without terminal records/quiescence must fail before dispatch.
				released, e := control.ReleasedLockRecordV2(held.Record, "0.1.1")
				if e != nil {
					t.Fatal(e)
				}
				if _, e := store.CompareAndSwap(context.Background(), held.Descriptor.Generation, released); e == nil {
					t.Fatal("unverified release admitted")
				}
				raw, e = os.ReadFile(path)
				if e != nil || json.Unmarshal(raw, &state) != nil {
					t.Fatal("final provider state")
				}
				if fmt.Sprint(state.Events) != fmt.Sprint(append(want, "lock")) {
					t.Fatal("unplanned writes", state.Events)
				}

			} else {
				if err == nil || len(value.JSON()) != 0 {
					t.Fatal("failure admitted")
				}
				if fault == "uncertain-control" {
					var response interface{ OriginalResponse() []byte }
					// The provider created the bucket and then failed; the
					// official client receives only the failure, so the
					// preserved evidence is the closed unknown-outcome record.
					uncertain := `{"category":"http","httpStatus":503,"outcome":"unknown","schema":"ControlBucketInsertFailureV1"}`
					if !errors.As(err, &response) || string(response.OriginalResponse()) != uncertain || !state.Created[names[1]] {
						t.Fatal("uncertain response lost", err)
					}
				}
			}
		})
	}
}

func installStorageFactorySDK(t *testing.T, c *ReadClient, sdk, path string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	python := filepath.Join(t.TempDir(), "python")
	script := "#!/bin/sh\nexport GORACE=atexit_sleep_ms=0\nexec " + quote(executable) + " -test.run='^TestStorageFactorySDKHelper$' -- --storage-factory-sdk " + quote(path) + " \"$@\"\n"
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	// Official-client reads served by the emulation find the same state.
	if err := os.WriteFile(filepath.Join(sdk, "storage-factory-state"), []byte(path), 0600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))
	scriptResponse(t, sdk, "info", string(marshalAuditCustody(t, map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "586.0.0"}, "installation": map[string]string{"sdk_root": root}})), 0)
}

// keepStateDirectory copies a connected run's records to
// $CTRLDB_KEEP_STATE_DIR/<test name> before cleanup, so record shapes can be
// inspected or turned into fixtures. It never runs unless explicitly set.
func keepStateDirectory(t *testing.T, local string) {
	t.Helper()
	keep := os.Getenv("CTRLDB_KEEP_STATE_DIR")
	if keep == "" {
		return
	}
	t.Cleanup(func() {
		target := filepath.Join(keep, strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()))
		entries, err := os.ReadDir(local)
		if err != nil || os.MkdirAll(target, 0700) != nil {
			t.Log("state directory not kept")
			return
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(local, entry.Name()))
			if err != nil || os.WriteFile(filepath.Join(target, entry.Name()), raw, 0600) != nil {
				t.Log("state file not kept")
			}
		}
	})
}
