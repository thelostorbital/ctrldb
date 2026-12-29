// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthSourceJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func growthSourceWrite(t *testing.T, dir control.StateDirectory, name string, value any) []byte {
	t.Helper()
	raw := growthSourceJSON(t, value)
	if err := os.WriteFile(filepath.Join(dir.Path(), name), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return raw
}

func growthSourceOwner(t *testing.T, a control.DeploymentApproval, at time.Time) json.RawMessage {
	t.Helper()
	scope := a.Scope()
	var lineage struct {
		PlanID          string `json:"planId"`
		PlanBytesSHA256 string `json:"planBytesSha256"`
		StepsSHA256     string `json:"stepsSha256"`
	}
	if json.Unmarshal(a.JSON(), &lineage) != nil {
		t.Fatal("approval fixture")
	}
	acquired, lease, until := approvedAt(a), at.Add(5*time.Minute), a.ValidUntil()
	r := control.LockRecordV2{Schema: control.LockRecordSchemaV2, Project: scope.Project, Environment: scope.Environment, State: control.LockStateHeld, WorkflowID: a.WorkflowID(), OperationID: scope.OperationID, PlanID: lineage.PlanID, PlanV1Hash: lineage.PlanBytesSHA256, PlanDocumentSHA256: scope.PlanSHA256, ContractHash: lineage.StepsSHA256, EnvelopeSHA256: scope.EnvelopeSHA256, EnvelopeBindingSHA256: scope.EnvelopeSHA256, AcquisitionID: strings.Repeat("2", 32), Holder: &control.BootstrapHolderV1{Account: scope.Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}, AcquiredAt: &acquired, HeartbeatAt: &at, LeaseUntil: &lease, AuthorizationValidUntil: &until, ExcludesHostAutomations: true, Readers: []string{}, Client: &control.LockClientV1{Schema: control.LockClientSchemaV1, HeartbeatSequence: 1}, CLIVersion: "v0.0.0-test"}
	_, record, err := control.SealLockRecordV2(r)
	if err != nil {
		t.Fatal(err)
	}
	return growthSourceJSON(t, struct {
		Schema     string                             `json:"schema"`
		Descriptor control.ProviderObjectDescriptorV1 `json:"descriptor"`
		Record     json.RawMessage                    `json:"record"`
		ObservedAt time.Time                          `json:"observedAt"`
		ValidUntil time.Time                          `json:"validUntil"`
	}{"EnvironmentOwnershipEvidenceV1", control.ProviderObjectDescriptorV1{Generation: 123, Size: int64(len(record)), CRC32C: crc32.Checksum(record, crc32.MakeTable(crc32.Castagnoli)), TimeCreated: at.Add(time.Microsecond)}, record, at, at.Add(30 * time.Second)})
}

func growthSourceOperation(t *testing.T, a control.DeploymentApproval, zone, kind, name, id, request string, at time.Time) []byte {
	t.Helper()
	base := "https://www.googleapis.com/compute/v1/projects/" + a.Scope().Project + "/zones/" + zone
	return growthSourceJSON(t, map[string]any{"kind": "compute#operation", "id": "9" + id, "name": "operation-" + id, "selfLink": base + "/operations/operation-" + id, "targetId": id, "targetLink": base + "/" + kind + "/" + name, "zone": base, "operationType": "insert", "status": "DONE", "user": a.Scope().Account, "insertTime": at.Add(time.Millisecond), "startTime": at.Add(time.Millisecond), "endTime": at.Add(2 * time.Millisecond), "clientOperationId": request, "progress": 100})
}

func growthSourceDisk(t *testing.T, dir control.StateDirectory, a control.DeploymentApproval, p provision.Plan, kind, id string, sent time.Time, previous []byte) ([]byte, ComputeIdentity) {
	t.Helper()
	r, err := p.DiskRequest(kind, sent)
	if err != nil {
		t.Fatal(err)
	}
	var body provisionedDiskBody
	if json.Unmarshal(r.Body, &body) != nil {
		t.Fatal("disk fixture")
	}
	requestID := "11111111-2222-4333-8444-555555555555"
	// Compute reports creation times in Pacific time; the deployment binds the
	// disk with that offset (live attempt 156).
	identity := ComputeIdentity{body.Name, id, sent.Add(time.Millisecond).In(time.FixedZone("PST", -8*60*60))}
	raw := growthSourceOperation(t, a, r.Zone, "disks", body.Name, id, requestID, sent)
	var op diskSubmissionWire
	if json.Unmarshal(raw, &op) != nil {
		t.Fatal("operation fixture")
	}
	operation := growthSourceJSON(t, op.diskInsertionWire)
	binding, _, err := provisionedDiskInputs(a.Scope().Account, r, identity, sent.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	var disk map[string]any
	if json.Unmarshal(r.Body, &disk) != nil {
		t.Fatal("body")
	}
	base := "https://www.googleapis.com/compute/v1/projects/" + r.Project + "/zones/" + r.Zone
	disk["id"], disk["selfLink"], disk["zone"], disk["creationTimestamp"], disk["status"] = id, base+"/disks/"+body.Name, base, identity.CreatedAt.Format(time.RFC3339Nano), "READY"
	disk["type"] = "https://www.googleapis.com/compute/v1/" + body.Type
	if r.ExpectedImage != nil {
		disk["sourceImage"] = "https://www.googleapis.com/compute/v1/" + body.SourceImage
		disk["sourceImageId"] = r.ExpectedImage.ID
	}
	canonicalDisk, err := matchProvisionedDisk(growthSourceJSON(t, disk), r, identity, body)
	if err != nil {
		t.Fatal(err)
	}
	observed := growthSourceJSON(t, struct {
		Schema, Binding        string
		Disk                   json.RawMessage
		ObservedAt, ValidUntil time.Time
	}{"ProvisionedDiskObservationV1", binding, canonicalDisk, sent.Add(3 * time.Millisecond), sent.Add(time.Minute)})
	proof := growthSourceJSON(t, struct {
		Schema                        string
		RequestID                     string
		Operation, Disk, Dependencies json.RawMessage
		ObservedAt                    time.Time
	}{"DeploymentDiskVerifiedV1", requestID, operation, observed, json.RawMessage(`{}`), sent.Add(4 * time.Millisecond)})
	intent := growthDiskIntent{Schema: "DeploymentDiskIntentV1", Scope: a.Scope(), Request: r, RequestID: requestID, DispatchedAt: sent, AuthorizedUntil: sent.Add(time.Minute), Ownership: growthSourceOwner(t, a, sent.Add(-time.Millisecond))}
	if len(previous) > 0 {
		intent.PredecessorSHA256 = backupHash(previous)
	}
	values := []any{intent, growthCreationResult{"DeploymentDiskResultV1", requestID, raw, true, sent.Add(3 * time.Millisecond)}, growthVerificationAttempt{"DeploymentDiskVerificationAttemptV1", requestID, proof, true, sent.Add(6 * time.Millisecond)}, growthCreationVerified{"DeploymentDiskVerifiedV1", requestID, proof, growthSourceOwner(t, a, sent.Add(5*time.Millisecond))}}
	prefix := "deployment-disk-" + a.Scope().OperationID + "-" + kind
	var records []json.RawMessage
	for i, suffix := range []string{"intent", "result", "verification", "verified"} {
		records = append(records, growthSourceWrite(t, dir, prefix+"."+suffix+".json", values[i]))
	}
	return growthSourceJSON(t, struct {
		Schema  string
		Scope   control.DeploymentOwnershipScope
		Records []json.RawMessage
	}{"DeploymentDiskCreationEvidenceV1", a.Scope(), records}), identity
}

func growthSourceInstance(t *testing.T, dir control.StateDirectory, a control.DeploymentApproval, p provision.Plan, sent time.Time, disks []byte, boot, data ComputeIdentity) json.RawMessage {
	t.Helper()
	r, err := p.InstanceRequest(sent)
	if err != nil {
		t.Fatal(err)
	}
	requestID := "22222222-2222-4333-8444-555555555555"
	target := sdkInstanceInsertTarget{Account: a.Scope().Account, Project: r.Project, Zone: r.Zone, RequestID: requestID, Body: r.Body, NetworkID: "3001", SubnetID: "3002", BootDiskID: boot.ID, DataDiskID: data.ID}
	var vm map[string]any
	if json.Unmarshal(r.Body, &vm) != nil {
		t.Fatal("instance fixture")
	}
	name := vm["name"].(string)
	base := "https://www.googleapis.com/compute/v1/"
	zone := base + "projects/" + r.Project + "/zones/" + r.Zone
	vm["id"], vm["selfLink"], vm["zone"], vm["creationTimestamp"], vm["status"] = "1001", zone+"/instances/"+name, zone, sent.Add(time.Millisecond).In(time.FixedZone("PST", -8*60*60)).Format(time.RFC3339Nano), "RUNNING"
	vm["machineType"] = base + vm["machineType"].(string)
	for i, value := range vm["disks"].([]any) {
		d := value.(map[string]any)
		d["source"], d["index"] = base+d["source"].(string), i
	}
	nic := vm["networkInterfaces"].([]any)[0].(map[string]any)
	nic["network"], nic["subnetwork"] = base+nic["network"].(string), base+nic["subnetwork"].(string)
	delete(nic, "accessConfigs")
	raw := growthSourceOperation(t, a, r.Zone, "instances", name, "1001", requestID, sent)
	submitted, err := parseInstanceSubmission(raw, target, sent, sent.Add(3*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	canonical, _, err := matchInstanceReadback(growthSourceJSON(t, vm), submitted, sent.Add(4*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	completed, err := matchCompletedInstanceOperation(raw, submitted, ComputeIdentity{name, "1001", sent.Add(time.Millisecond)}, sent.Add(4*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	preparation := growthSourceJSON(t, struct {
		Schema                                  string
		Target                                  sdkInstanceInsertTarget
		Dependencies, Permissions, BootMetadata json.RawMessage
		ValidUntil                              time.Time
	}{"DeploymentInstancePreparationV1", target, json.RawMessage(`{}`), json.RawMessage(`[]`), json.RawMessage(`{}`), sent.Add(time.Minute)})
	proof := growthSourceJSON(t, struct {
		Schema                            string
		RequestID                         string
		Operation, Instance, Dependencies json.RawMessage
		ObservedAt                        time.Time
	}{"DeploymentInstanceVerifiedV1", requestID, completed, canonical, json.RawMessage(`{}`), sent.Add(4 * time.Millisecond)})
	intent := growthInstanceIntent{Schema: "DeploymentInstanceIntentV1", Scope: a.Scope(), Request: r.ResourceRequest(), RequestID: requestID, DispatchedAt: sent, AuthorizedUntil: sent.Add(time.Minute), Ownership: growthSourceOwner(t, a, sent.Add(-time.Millisecond)), Preparation: preparation, ParentCreation: json.RawMessage(`{}`), DiskCreationSHA256: backupHash(disks)}
	values := []any{intent, growthCreationResult{"DeploymentInstanceResultV1", requestID, raw, true, sent.Add(3 * time.Millisecond)}, growthVerificationAttempt{"DeploymentInstanceVerificationAttemptV1", requestID, proof, true, sent.Add(6 * time.Millisecond)}, growthCreationVerified{"DeploymentInstanceVerifiedV1", requestID, proof, growthSourceOwner(t, a, sent.Add(5*time.Millisecond))}}
	for i, suffix := range []string{"intent", "result", "verification", "verified"} {
		growthSourceWrite(t, dir, "deployment-instance-"+a.Scope().OperationID+"-instance."+suffix+".json", values[i])
	}
	return growthSourceJSON(t, struct{ Instance, Dependencies json.RawMessage }{canonical, json.RawMessage(`{}`)})
}

func growthOriginalReleasedLock(t *testing.T, approval control.DeploymentApproval) []byte {
	t.Helper()
	held := approvedStoreRecord(t, approval, approvedAt(approval))
	released, err := control.ReleasedLockRecordV2(held, held.CLIVersion)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := control.SealLockRecordV2(released)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func growthSourceFixture(t *testing.T) (control.StateDirectory, control.DeploymentApproval, time.Time) {
	t.Helper()
	artifacts := deploymentHostArtifacts(t)
	p, parts, _, at := deploymentCostPartsFixtureConfigured(t, true, &artifacts.Review, 2592000)
	cost, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	review, _ := p.Review(at)
	guard := deletionGuardFixture(t)
	a, err := control.PrepareDeploymentStorageApproval(p, "op-1111111111111111", review.Account, review.Project, review.DocumentSHA256, cost, backupHash(cost), control.DeploymentStorageConsent{GuardPolicy: guard.Original, GuardSHA256: backupHash(guard.Original), RetainBootstrapBuckets: true, TrustGuardAdministrators: true}, at)
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(path, 0700) != nil {
		t.Fatal("fixture directory")
	}
	dir, err := control.NewStateDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	op := a.Scope().OperationID
	growthSourceWrite(t, dir, "deployment-approval-"+op+".json", json.RawMessage(a.JSON()))
	// Like control.createDeploymentDisk, the boot disk names the admin firewall
	// creation evidence as its predecessor (live attempt 156).
	// The verified record has the network resource shape the teardown
	// inventory reads (writeTeardownApplyRecords keeps existing records).
	var firewall []json.RawMessage
	for _, suffix := range []string{"intent", "result", "verification", "verified"} {
		var record any = struct{ Schema, RequestID string }{"DeploymentNetworkResource" + suffix, "r"}
		if suffix == "verified" {
			readback := map[string]any{"id": "4101", "name": "ctrldb-staging-iap", "creationTimestamp": approvedAt(a).Add(time.Minute).UTC().Format(time.RFC3339Nano)}
			record = map[string]any{"Schema": "DeploymentNetworkResourceVerifiedV1", "RequestID": "r", "Proof": map[string]any{"Readback": map[string]any{"Firewall": readback, "Dependencies": map[string]any{}}}, "Ownership": map[string]any{}}
		}
		firewall = append(firewall, growthSourceWrite(t, dir, "deployment-admin-firewall-"+op+"-admin-firewall."+suffix+".json", record))
	}
	firewallEvidence := growthSourceJSON(t, struct {
		Schema  string
		Scope   control.DeploymentOwnershipScope
		Records []json.RawMessage
	}{"DeploymentAdminFirewallCreationEvidenceV1", a.Scope(), firewall})
	bootEvidence, boot := growthSourceDisk(t, dir, a, p, "boot-disk", "2001", at.Add(10*time.Second), firewallEvidence)
	dataEvidence, data := growthSourceDisk(t, dir, a, p, "data-disk", "2002", at.Add(20*time.Second), bootEvidence)
	dependencies := growthSourceInstance(t, dir, a, p, at.Add(30*time.Second), dataEvidence, boot, data)
	inputs, err := p.HostBootstrap(at)
	if err != nil {
		t.Fatal(err)
	}
	volume := hosttransport.VolumeRequest{Schema: "HostVolumeRequestV1", OperationID: op, Project: inputs.Project, Zone: inputs.Zone, InstanceID: "1001", DiskID: data.ID, DeviceName: inputs.DataDevice, SizeBytes: inputs.DataSizeGiB << 30, Stack: inputs.StackDirectory, MountPoint: inputs.DataMount, FilesystemUUID: "12345678-1234-4567-89ab-123456789abc", ExpiresAt: at.Add(4 * time.Minute).Truncate(time.Second)}
	unit := "[Unit]\nDescription=CtrlDB approved data volume\n\n[Mount]\nWhat=/dev/disk/by-uuid/" + volume.FilesystemUUID + "\nWhere=" + volume.MountPoint + "\nType=xfs\nOptions=defaults,nodev,nosuid\n\n[Install]\nWantedBy=multi-user.target\n"
	prepared := hosttransport.VolumeReceipt{Schema: "HostVolumePreparedV1", RequestSHA256: backupHash(growthSourceJSON(t, volume)), UnitSHA256: backupHash([]byte(unit)), FilesystemUUID: volume.FilesystemUUID, Device: "8:16", MountID: "123"}
	verified := prepared
	verified.Schema = "HostVolumeVerifiedV1"
	installation := json.RawMessage(`{"Schema":"SyntheticInstallation"}`)
	growthSourceWrite(t, dir, "deployment-host-install-"+op+".verified.json", installation)
	planned := volume
	planned.ExpiresAt = time.Time{}
	values := map[string]any{
		"intent": struct {
			Schema, InstallationSHA256 string
			Request                    hosttransport.VolumeRequest
			Deadline                   time.Time
		}{"DeploymentHostVolumeIntentV1", backupHash(installation), planned, volume.ExpiresAt},
		"dispatch": hosttransport.VolumeReview{Request: volume, ProgramSHA256: strings.Repeat("b", 64)},
		"receipt":  prepared,
		"outcome":  hosttransport.VolumeOutcome{DispatchAttempted: true, Receipt: &prepared},
		"readback": struct {
			Verification hosttransport.VolumeReceipt
			Succeeded    bool
		}{verified, true},
		"verified": struct {
			Schema       string
			Request      hosttransport.VolumeRequest
			Verification hosttransport.VolumeReceipt
			Ownership    json.RawMessage
		}{"DeploymentHostVolumeVerifiedV1", volume, verified, growthSourceOwner(t, a, at.Add(45*time.Second))},
	}
	for suffix, value := range values {
		growthSourceWrite(t, dir, "deployment-host-volume-"+op+"."+suffix+".json", value)
	}
	session := growthSourceWrite(t, dir, "deployment-host-session-"+op+".outcome.json", struct {
		Schema   string
		Progress control.DeploymentHostSessionProgress
		Verified map[string][]byte
	}{"DeploymentHostSessionOutcomeV1", control.DeploymentHostSessionProgress{AdmissionDispatched: true, ClaimRecorded: true, Initialized: true, ProtectionReady: true, ProtectionCompleted: len(hostoperation.ProtectionKinds()), PITRBytesRecorded: true, Activated: true}, map[string][]byte{}})
	completed := at.Add(2 * time.Minute)
	gate := "deployment-storage-admission-" + op
	growthSourceWrite(t, dir, gate+".deployment-terminal-intent.json", struct {
		Schema, OperationID, SessionSHA256 string
		Dependencies                       json.RawMessage
		RecordedAt                         time.Time
	}{"DeploymentTerminalIntentV1", op, backupHash(session), dependencies, completed.Add(-time.Second)})
	released := growthOriginalReleasedLock(t, a)
	descriptor := control.DescribeContent(released)
	descriptor.Generation, descriptor.TimeCreated = 456, completed
	growthSourceWrite(t, dir, gate+".deployment-terminal-result.json", DeploymentCompletion{Schema: "DeploymentCompletionV1", OperationID: op, Released: control.ProviderObjectDescriptorV1{Generation: uint64(descriptor.Generation), Size: descriptor.Size, CRC32C: descriptor.CRC32C, TimeCreated: descriptor.TimeCreated}, ReleasedSHA256: backupHash(released), SessionSHA256: backupHash(session), Dependencies: dependencies, CompletedAt: completed})
	return dir, a, at.Add(24 * time.Hour)
}

func TestDiskGrowthSourceReadsHistoricalCreationAndVolumeWithoutRenewingApproval(t *testing.T) {
	dir, a, at := growthSourceFixture(t)
	s, err := readDiskGrowthSource(dir, a.Scope().OperationID, at)
	if err != nil {
		t.Fatal(err)
	}
	if a.ValidAt(at) || s.approval.ValidAt(at) || s.host.Instance.ID != "1001" || s.host.Data.ID != "2002" || s.host.Boot.ID != "2001" || s.data.SizeGiB != s.inputs.DataSizeGiB || s.volume.FilesystemUUID != s.receipt.FilesystemUUID || s.volumeHash == "" || !s.unchanged() {
		t.Fatal("historical records were not bound or old approval was renewed")
	}
	path := filepath.Join(dir.Path(), "deployment-host-volume-"+a.Scope().OperationID+".receipt.json")
	if os.WriteFile(path, []byte(`{}`), 0600) != nil || s.unchanged() {
		t.Fatal("changed historical receipt remained usable")
	}
}

func TestDiskGrowthSourceRejectsIncompleteOrContradictoryCreation(t *testing.T) {
	dir, a, at := growthSourceFixture(t)
	op := a.Scope().OperationID
	if _, err := readDiskGrowthSource(dir, op, at); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		file, field string
		value       any
	}{
		{"deployment-disk-" + op + "-data-disk.result.json", "TransportSucceeded", false},
		{"deployment-disk-" + op + "-data-disk.intent.json", "PredecessorSHA256", strings.Repeat("f", 64)},
		{"deployment-disk-" + op + "-boot-disk.intent.json", "PredecessorSHA256", strings.Repeat("f", 64)},
		{"deployment-admin-firewall-" + op + "-admin-firewall.verified.json", "RequestID", "44444444-4444-4333-8444-555555555555"},
		{"deployment-disk-" + op + "-boot-disk.verified.json", "RequestID", "22222222-2222-4333-8444-555555555555"},
		{"deployment-disk-" + op + "-boot-disk.verification.json", "Succeeded", false},
		{"deployment-instance-" + op + "-instance.intent.json", "DiskCreationSHA256", strings.Repeat("f", 64)},
		{"deployment-instance-" + op + "-instance.result.json", "TransportSucceeded", false},
		{"deployment-host-volume-" + op + ".outcome.json", "DispatchAttempted", false},
		{"deployment-host-volume-" + op + ".readback.json", "Succeeded", false},
		{"deployment-host-volume-" + op + ".receipt.json", "filesystemUUID", "12345678-1234-4567-89ab-123456789abd"},
		{"deployment-storage-admission-" + op + ".deployment-terminal-result.json", "sessionSHA256", strings.Repeat("f", 64)},
	}
	for _, tc := range cases {
		t.Run(tc.file+tc.field, func(t *testing.T) {
			path := filepath.Join(dir.Path(), tc.file)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.WriteFile(path, original, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			var value map[string]json.RawMessage
			if json.Unmarshal(original, &value) != nil {
				t.Fatal("fixture")
			}
			old := append([]byte(`"`+tc.field+`":`), value[tc.field]...)
			next := append([]byte(`"`+tc.field+`":`), growthSourceJSON(t, tc.value)...)
			changed := bytes.Replace(original, old, next, 1)
			if bytes.Equal(changed, original) || os.WriteFile(path, changed, 0600) != nil {
				t.Fatal("fixture mutation failed")
			}
			if _, err := readDiskGrowthSource(dir, op, at); err == nil {
				t.Fatal("contradictory record accepted")
			}
		})
	}
	for _, fault := range []string{"missing", "duplicate", "alias", "unknown", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(dir.Path(), "deployment-host-volume-"+op+".verified.json")
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.WriteFile(path, original, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			raw := append([]byte(nil), original...)
			switch fault {
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "duplicate":
				raw = append([]byte(`{"Schema":"DeploymentHostVolumeVerifiedV1",`), raw[1:]...)
			case "alias":
				raw = []byte(strings.Replace(string(raw), `"Schema":`, `"schema":`, 1))
			case "unknown":
				raw = append([]byte(`{"Unexpected":true,`), raw[1:]...)
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			}
			if fault != "missing" {
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := readDiskGrowthSource(dir, op, at); err == nil {
				t.Fatal("malformed record accepted")
			}
		})
	}
}

func TestDiskGrowthSourceRejectsChangedIncarnationOwnerAndTime(t *testing.T) {
	dir, a, at := growthSourceFixture(t)
	op := a.Scope().OperationID
	if _, err := readDiskGrowthSource(dir, op, at); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"numeric replacement", "owner acquisition", "owner checksum", "future dispatch", "late result", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			name := "deployment-disk-" + op + "-data-disk.intent.json"
			if fault == "numeric replacement" || fault == "late result" {
				name = "deployment-disk-" + op + "-data-disk.result.json"
			}
			path := filepath.Join(dir.Path(), name)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, original, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			switch fault {
			case "symlink":
				target := filepath.Join(t.TempDir(), "record.json")
				if os.WriteFile(target, original, 0600) != nil || os.Remove(path) != nil || os.Symlink(target, path) != nil {
					t.Fatal("symlink fixture")
				}
			case "numeric replacement", "late result":
				var r growthCreationResult
				if json.Unmarshal(original, &r) != nil {
					t.Fatal("result fixture")
				}
				if fault == "numeric replacement" {
					r.Response = bytes.Replace(r.Response, []byte(`"targetId":"2002"`), []byte(`"targetId":"2003"`), 1)
				} else {
					r.ReceivedAt = a.ValidUntil().Add(time.Second)
				}
				growthSourceWrite(t, dir, name, r)
			default:
				var r growthDiskIntent
				if json.Unmarshal(original, &r) != nil {
					t.Fatal("intent fixture")
				}
				if fault == "future dispatch" {
					r.DispatchedAt = at.Add(time.Minute)
				} else {
					var e struct {
						Schema     string                             `json:"schema"`
						Descriptor control.ProviderObjectDescriptorV1 `json:"descriptor"`
						Record     json.RawMessage                    `json:"record"`
						ObservedAt time.Time                          `json:"observedAt"`
						ValidUntil time.Time                          `json:"validUntil"`
					}
					if json.Unmarshal(r.Ownership, &e) != nil {
						t.Fatal("owner fixture")
					}
					if fault == "owner checksum" {
						e.Descriptor.CRC32C++
					} else {
						owner, err := control.ParseLockRecordV2(e.Record)
						if err != nil {
							t.Fatal(err)
						}
						owner.AcquisitionID = strings.Repeat("4", 32)
						_, e.Record, err = control.SealLockRecordV2(owner)
						if err != nil {
							t.Fatal(err)
						}
						e.Descriptor.Size = int64(len(e.Record))
						e.Descriptor.CRC32C = crc32.Checksum(e.Record, crc32.MakeTable(crc32.Castagnoli))
					}
					r.Ownership = growthSourceJSON(t, e)
				}
				growthSourceWrite(t, dir, name, r)
			}
			if _, err := readDiskGrowthSource(dir, op, at); err == nil {
				t.Fatal("changed original evidence accepted")
			}
		})
	}
}
