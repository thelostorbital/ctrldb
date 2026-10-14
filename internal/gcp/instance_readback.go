// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

const instanceReadbackProjection = "id,name,selfLink,zone,creationTimestamp,status,machineType,canIpForward,deletionProtection,labels,tags.items,disks[].source,disks[].deviceName,disks[].index,disks[].boot,disks[].autoDelete,disks[].interface,disks[].mode,disks[].type,networkInterfaces[].network,networkInterfaces[].subnetwork,networkInterfaces[].networkIP,networkInterfaces[].stackType,networkInterfaces[].accessConfigs,networkInterfaces[].ipv6AccessConfigs,networkInterfaces[].externalIpv6,metadata.items[].key,metadata.items[].value,serviceAccounts[].email,serviceAccounts[].scopes,scheduling.automaticRestart,scheduling.onHostMaintenance,scheduling.preemptible,scheduling.provisioningModel,scheduling.maxRunDuration,scheduling.terminationTime,scheduling.instanceTerminationAction,resourceStatus.scheduling.terminationTimestamp,shieldedInstanceConfig.enableSecureBoot,shieldedInstanceConfig.enableVtpm,shieldedInstanceConfig.enableIntegrityMonitoring,reservationAffinity.consumeReservationType"
const instanceOperationProjection = "id,name,selfLink,targetId,targetLink,operationType,status,user,insertTime,endTime,error,clientOperationId,zone,httpErrorStatusCode,httpErrorMessage,kind,progress,startTime"
const instanceReadbackKeys = "id name selfLink zone creationTimestamp status machineType canIpForward deletionProtection labels managed-by environment purpose tags items disks source deviceName index boot autoDelete interface mode type networkInterfaces network subnetwork networkIP stackType accessConfigs ipv6AccessConfigs externalIpv6 metadata key value serviceAccounts email scopes scheduling automaticRestart onHostMaintenance preemptible provisioningModel maxRunDuration terminationTime instanceTerminationAction resourceStatus terminationTimestamp shieldedInstanceConfig enableSecureBoot enableVtpm enableIntegrityMonitoring reservationAffinity consumeReservationType"

type instanceExpectedDisk struct {
	Source, DeviceName    string
	Boot, AutoDelete      bool
	Type, Mode, Interface string
}
type instanceExpectedNIC struct {
	Network, Subnetwork, NetworkIP, StackType string
}
type instanceMetadataItem struct{ Key, Value string }
type instanceServiceAccount struct {
	Email  string
	Scopes []string
}
type instanceExpectedBody struct {
	Name, MachineType string
	Labels            map[string]string
	Tags              struct {
		Items []string `json:"items"`
	}
	Disks             []instanceExpectedDisk
	NetworkInterfaces []instanceExpectedNIC
	Metadata          struct {
		Items []instanceMetadataItem `json:"items"`
	}
	ServiceAccounts []instanceServiceAccount
}
type instanceObservedNIC struct {
	Network, Subnetwork, NetworkIP, StackType string
	AccessConfigs                             []json.RawMessage `json:"accessConfigs"`
	IPv6AccessConfigs                         []json.RawMessage `json:"ipv6AccessConfigs"`
	ExternalIPv6                              string            `json:"externalIpv6"`
}

// The projected response is deliberately narrow: extra or case-aliased fields,
// including a second external address or unreviewed metadata, are refused.
type instanceReadbackWire struct {
	ID, Name, SelfLink, Zone, CreationTimestamp, Status, MachineType string
	CanIPForward                                                     *bool `json:"canIpForward"`
	DeletionProtection                                               *bool `json:"deletionProtection"`
	Labels                                                           map[string]string
	Tags                                                             struct {
		Items []string `json:"items"`
	}
	Disks             []hostAttachmentWire
	NetworkInterfaces []instanceObservedNIC
	Metadata          struct {
		Items []instanceMetadataItem `json:"items"`
	}
	ServiceAccounts []instanceServiceAccount
	Scheduling      struct {
		AutomaticRestart, Preemptible                              *bool
		OnHostMaintenance, ProvisioningModel                       string
		MaxRunDuration, TerminationTime, InstanceTerminationAction json.RawMessage
	}
	ResourceStatus struct {
		Scheduling struct {
			TerminationTimestamp json.RawMessage
		}
	}
	ShieldedInstanceConfig struct {
		EnableSecureBoot, EnableVtpm, EnableIntegrityMonitoring *bool
	}
	ReservationAffinity struct{ ConsumeReservationType string }
}

type instanceInsertionObservation struct {
	operation, instance    []byte
	identity               ComputeIdentity
	observedAt, validUntil time.Time
}

func (v instanceInsertionObservation) matches(s instanceSubmission, now time.Time) bool {
	return len(v.operation) > 0 && len(v.instance) > 0 && v.identity.ID == s.instanceID &&
		v.identity.Name == s.instanceName && !now.Before(v.observedAt) && now.Before(v.validUntil)
}

func matchingInstanceMetadata(got, want []instanceMetadataItem) bool {
	if len(got) != len(want) {
		return false
	}
	actual, expected := make(map[string]string, len(got)), make(map[string]string, len(want))
	for _, item := range got {
		if _, exists := actual[item.Key]; exists {
			return false
		}
		actual[item.Key] = item.Value
	}
	for _, item := range want {
		if _, exists := expected[item.Key]; exists {
			return false
		}
		expected[item.Key] = item.Value
	}
	return maps.Equal(actual, expected)
}

func matchInstanceReadback(raw []byte, s instanceSubmission, now time.Time) ([]byte, ComputeIdentity, error) {
	fail := func() ([]byte, ComputeIdentity, error) { return nil, ComputeIdentity{}, errInstanceInsert }
	if !s.target.valid() || !validNetworkID(s.instanceID) || now.Before(s.receivedAt) || len(raw) > 128<<10 {
		return fail()
	}
	var w instanceReadbackWire
	if decodeNetworkProviderJSON(raw, &w) != nil || !backupAuditExactJSON(raw, instanceReadbackKeys) {
		return fail()
	}
	return matchInstanceReadbackWire(w, s, now)
}

// The live provider decoder above enforces its exact projection. Historical
// journals contain the struct's canonical encoding instead; a caller must
// validate that separate encoding before reusing these same semantic checks.
func matchInstanceReadbackWire(w instanceReadbackWire, s instanceSubmission, now time.Time) ([]byte, ComputeIdentity, error) {
	fail := func() ([]byte, ComputeIdentity, error) { return nil, ComputeIdentity{}, errInstanceInsert }
	if !s.target.valid() || !validNetworkID(s.instanceID) || now.Before(s.receivedAt) {
		return fail()
	}
	var expected instanceExpectedBody
	if json.Unmarshal(s.target.Body, &expected) != nil || expected.Name != s.instanceName {
		return fail()
	}
	created, err := time.Parse(time.RFC3339Nano, w.CreationTimestamp)
	zone := "projects/" + s.target.Project + "/zones/" + s.target.Zone
	if err != nil || created.Before(s.dispatchedAt) || created.After(now) || w.ID != s.instanceID || w.Name != s.instanceName ||
		!computeSelfLinkMatches(w.SelfLink, zone+"/instances/"+s.instanceName) || !computeSelfLinkMatches(w.Zone, zone) ||
		w.Status != "RUNNING" || !computeSelfLinkMatches(w.MachineType, expected.MachineType) ||
		w.CanIPForward == nil || *w.CanIPForward || w.DeletionProtection == nil || !*w.DeletionProtection ||
		!maps.Equal(w.Labels, expected.Labels) || !slices.Equal(w.Tags.Items, expected.Tags.Items) ||
		len(w.Disks) != 2 || len(w.NetworkInterfaces) != 1 || len(w.ServiceAccounts) != 1 {
		return fail()
	}
	for i, disk := range w.Disks {
		want := expected.Disks[i]
		if disk.Index == nil || *disk.Index != i || disk.Boot == nil || *disk.Boot != want.Boot ||
			disk.AutoDelete == nil || *disk.AutoDelete != want.AutoDelete || disk.Device != want.DeviceName ||
			!computeSelfLinkMatches(disk.Source, want.Source) || disk.Type != want.Type || disk.Mode != want.Mode || disk.Interface != want.Interface {
			return fail()
		}
	}
	nic, wantNIC := w.NetworkInterfaces[0], expected.NetworkInterfaces[0]
	if !computeSelfLinkMatches(nic.Network, wantNIC.Network) || !computeSelfLinkMatches(nic.Subnetwork, wantNIC.Subnetwork) ||
		nic.NetworkIP != wantNIC.NetworkIP || nic.StackType != "IPV4_ONLY" || len(nic.AccessConfigs) != 0 ||
		len(nic.IPv6AccessConfigs) != 0 || nic.ExternalIPv6 != "" {
		return fail()
	}
	if w.ServiceAccounts[0].Email != expected.ServiceAccounts[0].Email ||
		!slices.Equal(w.ServiceAccounts[0].Scopes, expected.ServiceAccounts[0].Scopes) ||
		w.Scheduling.AutomaticRestart == nil || !*w.Scheduling.AutomaticRestart ||
		w.Scheduling.Preemptible == nil || *w.Scheduling.Preemptible ||
		w.Scheduling.OnHostMaintenance != "MIGRATE" || w.Scheduling.ProvisioningModel != "STANDARD" ||
		len(w.Scheduling.MaxRunDuration) != 0 || len(w.Scheduling.TerminationTime) != 0 ||
		len(w.Scheduling.InstanceTerminationAction) != 0 || len(w.ResourceStatus.Scheduling.TerminationTimestamp) != 0 ||
		w.ShieldedInstanceConfig.EnableSecureBoot == nil || !*w.ShieldedInstanceConfig.EnableSecureBoot ||
		w.ShieldedInstanceConfig.EnableVtpm == nil || !*w.ShieldedInstanceConfig.EnableVtpm ||
		w.ShieldedInstanceConfig.EnableIntegrityMonitoring == nil || !*w.ShieldedInstanceConfig.EnableIntegrityMonitoring ||
		w.ReservationAffinity.ConsumeReservationType != "NO_RESERVATION" ||
		!matchingInstanceMetadata(w.Metadata.Items, expected.Metadata.Items) {
		return fail()
	}
	canonical, err := json.Marshal(w)
	if err != nil {
		return fail()
	}
	return canonical, ComputeIdentity{Name: w.Name, ID: w.ID, CreatedAt: created}, nil
}

func matchCompletedInstanceOperation(raw []byte, s instanceSubmission, identity ComputeIdentity, now time.Time) ([]byte, error) {
	var w instanceSubmissionWire
	var submitted instanceSubmissionWire
	if !validNetworkID(s.operationID) || identity.ID != s.instanceID || identity.Name != s.instanceName ||
		decodeNetworkProviderJSON(raw, &w) != nil || decodeNetworkProviderJSON(s.response, &submitted) != nil ||
		!backupAuditExactJSON(raw, "id name selfLink targetId targetLink operationType status user insertTime endTime error clientOperationId zone httpErrorStatusCode httpErrorMessage kind progress startTime") {
		return nil, errInstanceInsert
	}
	zone := "projects/" + s.target.Project + "/zones/" + s.target.Zone
	if w.ID != s.operationID || w.Name != s.operationName || !computeSelfLinkMatches(w.SelfLink, zone+"/operations/"+s.operationName) ||
		w.TargetID != s.instanceID || !computeSelfLinkMatches(w.TargetLink, zone+"/instances/"+s.instanceName) ||
		!computeSelfLinkMatches(w.Zone, zone) || w.ClientOperationID != s.target.RequestID || w.User != s.target.Account ||
		w.OperationType != "insert" || w.Kind != "compute#operation" || w.Status != "DONE" ||
		len(w.Error) != 0 || w.HTTPErrorStatusCode != 0 || w.HTTPErrorMessage != "" || w.Progress < 0 || w.Progress > 100 ||
		w.InsertTime.IsZero() || !w.InsertTime.Equal(submitted.InsertTime) ||
		(!submitted.StartTime.IsZero() && !w.StartTime.Equal(submitted.StartTime)) ||
		(!submitted.EndTime.IsZero() && !w.EndTime.Equal(submitted.EndTime)) ||
		w.InsertTime.Before(s.dispatchedAt) || w.InsertTime.After(s.receivedAt) ||
		(!w.StartTime.IsZero() && (w.StartTime.Before(w.InsertTime) || w.StartTime.After(now))) ||
		w.EndTime.IsZero() || w.EndTime.Before(w.InsertTime) || w.EndTime.Before(identity.CreatedAt) || w.EndTime.After(now) {
		return nil, errInstanceInsert
	}
	return json.Marshal(w)
}

// observeSubmittedInstance reads only the original zonal operation and its
// numeric target ID. It makes two complete, matching observations; no listing,
// name fallback, mutation, or retry occurs. This does not prove disk/network
// custody, approval, host installation, or deletion authority.
func (c *ReadClient) observeSubmittedInstance(ctx context.Context, s instanceSubmission, request provision.InstanceCreationRequest) (instanceInsertionObservation, error) {
	var result instanceInsertionObservation
	fail := func() (instanceInsertionObservation, error) {
		return result, &ReadError{kind: ReadFailureIdentity, source: "submitted VM readback"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil ||
		len(s.response) == 0 || request.Project != s.target.Project || request.Zone != s.target.Zone || !bytes.Equal(request.Body, s.target.Body) {
		return fail()
	}
	original, err := parseInstanceSubmission(s.response, s.target, s.dispatchedAt, s.receivedAt)
	if err != nil || original.operationID != s.operationID || original.operationName != s.operationName ||
		original.instanceID != s.instanceID || original.instanceName != s.instanceName {
		return fail()
	}
	started := c.clock().UTC()
	if started.Before(s.receivedAt) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	previous := started
	fresh := func() (time.Time, bool) {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return time.Time{}, false
		}
		previous = now
		return now, true
	}
	common, _, err := c.readIdentity(ctx, commandContext{account: s.target.Account, project: s.target.Project, zone: s.target.Zone})
	if err != nil {
		return fail()
	}
	if _, ok := fresh(); !ok {
		return fail()
	}
	vmArgs := hostDiskArguments(common, "instances", s.instanceID, instanceReadbackProjection)
	opArgs := append(globalArguments(common, "compute", "operations", "describe", s.operationName), "--zone="+s.target.Zone, "--format=json("+instanceOperationProjection+")")
	var priorVM, priorOp []byte
	for i := 0; i < 2; i++ {
		vmRaw, e := c.run(ctx, "submitted VM numeric identity", vmArgs)
		if e != nil {
			return fail()
		}
		now, ok := fresh()
		if !ok {
			return fail()
		}
		vm, identity, e := matchInstanceReadback(vmRaw, s, now)
		if e != nil || i > 0 && (!bytes.Equal(vm, priorVM) || identity != result.identity) {
			return fail()
		}
		opRaw, e := c.run(ctx, "submitted VM original operation", opArgs)
		if e != nil {
			return fail()
		}
		now, ok = fresh()
		if !ok {
			return fail()
		}
		op, e := matchCompletedInstanceOperation(opRaw, s, identity, now)
		if e != nil || i > 0 && !bytes.Equal(op, priorOp) {
			return fail()
		}
		priorVM, priorOp, result.identity = vm, op, identity
		result.operation = bytes.Clone(op)
	}
	if _, ok := fresh(); !ok {
		return fail()
	}
	result.instance = bytes.Clone(priorVM)
	result.observedAt, result.validUntil = started, until
	return result, nil
}
