// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errTeardownInventory = errors.New("teardown inventory incomplete; a completed apply's records are required and are never inferred")

var (
	teardownMonitoringRecord = regexp.MustCompile(`^monitoring-(descriptor-[0-9]{2}|channel-[0-9]{2}|policy-[a-z][a-z0-9_]{1,40})-result$`)
	teardownDecimalID        = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
)

// teardownProtectedKinds are the protected backup storage kinds. Apply always
// requires the project deletion guard, which denies bucket deletion to every
// principal and is never removed by CtrlDB, so the backup buckets cannot be
// deleted while it exists. Their deny policies, tag bindings and tags stay
// with them, keeping the retained backups protected.
var teardownProtectedKinds = []string{"deny-policy", "tag-binding", "bucket", "tag-value", "tag-key"}

const teardownUncertainReason = "the failed apply recorded an attempt but no verified result: the resource may exist without a proven identity, so teardown never deletes it; investigate it by its original request"

const teardownProtectedReason = "protected backup storage: the project deletion guard required by apply denies bucket deletion to every principal, so the bucket and its deny policy and tags are retained"

// readTeardownInventory returns the original identity of every resource one
// completed apply created, in teardown dependency order, read only from that
// apply's own verified records in the state directory, and separately the
// protected backup storage that teardown retains. Enabled APIs and the
// permanent control and audit buckets are never part of it. A missing,
// malformed or unsuccessful record refuses: nothing is selected by name alone.
func readTeardownInventory(directory control.StateDirectory, operation string) ([]provision.TeardownResource, []provision.TeardownRetained, error) {
	// A failed apply that was closed (DeploymentClosedAfterFailureV1) has
	// records only for the steps it reached; its uncertain writes are retained.
	partial := false
	var uncertain []string
	if _, err := directory.ReadRecord("deployment-storage-admission-"+operation+".deployment-terminal-result.json", control.MaxEnvelopeBytes); err != nil {
		closed, err := readFailedApplyClosure(directory, operation)
		if err != nil {
			return nil, nil, err
		}
		partial, uncertain = true, closed.Uncertain
	}
	resources, found, err := readTeardownRecords(directory, operation, partial)
	if err != nil {
		return nil, nil, err
	}
	if partial && !slices.Equal(found, uncertain) {
		return nil, nil, fmt.Errorf("%w: uncertain writes differ from the closure record", errTeardownInventory)
	}
	var deletable []provision.TeardownResource
	var retained []provision.TeardownRetained
	for _, step := range uncertain {
		retained = append(retained, provision.TeardownRetained{Name: "uncertain write " + step, Reason: teardownUncertainReason})
	}
	for _, r := range resources {
		if slices.Contains(teardownProtectedKinds, r.Kind) {
			retained = append(retained, provision.TeardownRetained{Name: r.Kind + " " + r.Name, Reason: teardownProtectedReason})
			continue
		}
		deletable = append(deletable, r)
	}
	return deletable, retained, nil
}

// readTeardownRecords reads the recorded identity of every resource step. In
// partial mode (a failed apply) a step without its verified record is skipped
// when it was never attempted, and reported as uncertain when its intent (or
// an unsuccessful result) exists: it may exist, but has no proven identity.
func readTeardownRecords(directory control.StateDirectory, operation string, partial bool) ([]provision.TeardownResource, []string, error) {
	// Each refusal names the record step it could not read.
	fail := func(record string) ([]provision.TeardownResource, []string, error) {
		return nil, nil, fmt.Errorf("%w: %s", errTeardownInventory, record)
	}
	gate := "deployment-storage-admission-" + operation
	exists := func(name string) bool {
		_, err := os.Lstat(filepath.Join(directory.Path(), name))
		return err == nil
	}
	read := func(name string, out any) bool {
		raw, err := directory.ReadRecord(name, control.MaxEnvelopeBytes)
		return err == nil && json.Unmarshal(raw, out) == nil
	}
	if !partial && !read(gate+".deployment-terminal-result.json", &struct{}{}) {
		return fail("terminal result")
	}
	var uncertain []string
	// skip reports, in partial mode only, a step whose verified record is
	// absent: uncertain when any attempt record exists, else never attempted.
	skip := func(id, verified string, attempts ...string) bool {
		if !partial || exists(verified) {
			return false
		}
		for _, attempt := range attempts {
			if exists(attempt) {
				uncertain = append(uncertain, id)
				break
			}
		}
		return true
	}
	var resources []provision.TeardownResource
	add := func(kind, step, name, id, created string) bool {
		if name == "" || id == "" {
			return false
		}
		resources = append(resources, provision.TeardownResource{Kind: kind, Step: step, Name: name, ID: id, Created: created})
		return true
	}
	addCompute := func(kind, step string, c teardownComputeIdentity) bool {
		if !c.valid() || !add(kind, step, c.Name, c.ID, c.Created) {
			return false
		}
		resources[len(resources)-1].Location = c.location()
		return true
	}
	// proof reads the verified record of one controller step and decodes the
	// provider proof it carries.
	proof := func(file string, out any) bool {
		var verified struct {
			Schema string
			Proof  json.RawMessage
		}
		return read(file, &verified) && strings.HasSuffix(verified.Schema, "VerifiedV1") && json.Unmarshal(verified.Proof, out) == nil
	}
	step := func(id string) string { return "deployment-" + id + "-" + operation + "-" + id + ".verified.json" }
	intent := func(id string) string { return "deployment-" + id + "-" + operation + "-" + id + ".intent.json" }
	generic := func(id string) bool { return skip(id, step(id), intent(id)) }

	var firewall DeploymentApplicationFirewall
	if !skip("application-firewall", gate+".application-firewall-verified.json", gate+".application-firewall-intent.json", gate+".application-firewall-result.json") && (!read(gate+".application-firewall-verified.json", &firewall) || firewall.Schema != "DeploymentApplicationFirewallV1" || !teardownDecimalID.MatchString(firewall.ID) || !add("compute-firewall-application", "application-firewall", firewall.Name, firewall.ID, "")) {
		return fail("application-firewall")
	}
	var job struct {
		Response struct {
			Name         string `json:"name"`
			CreationTime string `json:"creationTime"`
		}
		Succeeded bool
	}
	if partial && (!read(gate+".dr-transfer-job-result.json", &job) || !job.Succeeded) {
		if exists(gate+".dr-transfer-job-intent.json") || exists(gate+".dr-transfer-job-result.json") {
			uncertain = append(uncertain, "dr-transfer-job")
		}
	} else if !read(gate+".dr-transfer-job-result.json", &job) || !job.Succeeded || !strings.HasPrefix(job.Response.Name, "transferJobs/") || !add("transfer-job", "dr-transfer-job", job.Response.Name, job.Response.CreationTime, job.Response.CreationTime) {
		return fail("dr-transfer-job")
	}
	monitoring, attempted, err := teardownMonitoringInventory(directory, gate, partial)
	if err != nil {
		return fail("monitoring")
	}
	resources = append(resources, monitoring...)
	uncertain = append(uncertain, attempted...)

	var instance struct{ Instance json.RawMessage }
	var vm struct {
		teardownComputeIdentity
		DeletionProtection *bool `json:"deletionProtection"`
	}
	if !skip("instance", "deployment-instance-"+operation+"-instance.verified.json", "deployment-instance-"+operation+"-instance.intent.json") {
		if !proof("deployment-instance-"+operation+"-instance.verified.json", &instance) || json.Unmarshal(instance.Instance, &vm) != nil || vm.DeletionProtection == nil || !teardownSameTime(vm.Created, vm.Created) {
			return fail("instance")
		}
		if *vm.DeletionProtection && !addCompute("compute-instance-protection", "instance-protection", vm.teardownComputeIdentity) {
			return fail("instance-protection")
		}
		if !addCompute("compute-instance", "instance", vm.teardownComputeIdentity) {
			return fail("instance")
		}
	}
	for _, id := range []string{"data-disk", "boot-disk"} {
		var disk struct{ Disk json.RawMessage }
		var wrapped struct{ Disk json.RawMessage }
		var identity teardownComputeIdentity
		if skip(id, "deployment-disk-"+operation+"-"+id+".verified.json", "deployment-disk-"+operation+"-"+id+".intent.json") {
			continue
		}
		if !proof("deployment-disk-"+operation+"-"+id+".verified.json", &disk) || json.Unmarshal(disk.Disk, &wrapped) != nil || json.Unmarshal(wrapped.Disk, &identity) != nil || !addCompute("compute-disk", id, identity) {
			return fail(id)
		}
	}
	for _, id := range []string{"host-metrics-binding", "host-read-binding"} {
		var intent struct {
			Request provision.ResourceCreationRequest
		}
		var binding provision.HostReadBindingBody
		var done struct{}
		if generic(id) {
			continue
		}
		if !read("deployment-"+id+"-"+operation+"-"+id+".intent.json", &intent) || !proof(step(id), &done) || json.Unmarshal(intent.Request.Body, &binding) != nil || len(binding.Members) != 1 || !add("project-binding", id, binding.Role, binding.Members[0], "") {
			return fail(id)
		}
	}
	for _, id := range []string{"host-metrics-role", "escrow-writer", "host-read-role"} {
		var result struct{ Result IAMRoleObservation }
		if generic(id) {
			continue
		}
		if !proof(step(id), &result) || result.Result.Deleted || !add("iam-role", id, result.Result.Name, result.Result.Name, "") {
			return fail(id)
		}
	}
	for _, id := range []string{"backup-deny", "dr-backup-deny"} {
		var result struct{ Result BackupDenyObservation }
		if generic(id) {
			continue
		}
		if !proof(step(id), &result) || !add("deny-policy", id, result.Result.Name, result.Result.UID, result.Result.CreatedAt.UTC().Format(time.RFC3339Nano)) {
			return fail(id)
		}
	}
	for _, id := range []string{"backup-tag-binding", "dr-backup-tag-binding"} {
		var result struct{ Result BackupTagObservation }
		if generic(id) {
			continue
		}
		if !proof(step(id), &result) || result.Result.Location == "" || !add("tag-binding", id, result.Result.BindingName, result.Result.ValueID, "") {
			return fail(id)
		}
		resources[len(resources)-1].Location = result.Result.Location
	}
	for _, id := range []string{"backup", "dr-backup"} {
		var result struct {
			Result struct{ Bucket control.BucketDescriptor }
		}
		if generic(id) {
			continue
		}
		if !proof(step(id), &result) {
			return fail(id)
		}
		b := result.Result.Bucket
		if b.Generation <= 0 || !add("bucket", id, b.Identity.Name, strconv.FormatInt(b.Generation, 10), b.TimeCreated.UTC().Format(time.RFC3339Nano)) {
			return fail(id)
		}
	}
	for _, id := range []string{"backup-tag-home", "backup-tag-dr", "backup-tag-key"} {
		var result struct{ Result struct{ Name string } }
		if generic(id) {
			continue
		}
		kind := "tag-value"
		if id == "backup-tag-key" {
			kind = "tag-key"
		}
		if !proof(step(id), &result) || !add(kind, id, result.Result.Name, result.Result.Name, "") {
			return fail(id)
		}
	}
	secrets, err := teardownSecretSteps(directory, operation, partial)
	if err != nil {
		return fail("secrets")
	}
	for _, id := range secrets {
		var result struct {
			Result struct{ Sink EscrowSinkIdentity }
		}
		if generic(id) {
			continue
		}
		if !proof(step(id), &result) || result.Result.Sink.CreatedAt.IsZero() || !add("secret", id, result.Result.Sink.Name, result.Result.Sink.CreatedAt.UTC().Format(time.RFC3339Nano), result.Result.Sink.CreatedAt.UTC().Format(time.RFC3339Nano)) {
			return fail(id)
		}
	}
	for _, id := range []string{"host-identity", "transfer-identity"} {
		// The proof's Identity is the verified readback: the account with its
		// keys and policy (DeploymentIdentityVerifiedV1).
		var result struct {
			Identity struct{ Identity provisionedIdentityWire }
		}
		account := &result.Identity.Identity
		if generic(id) {
			continue
		}
		if !proof(step(id), &result) || !iamUniqueIDPattern.MatchString(account.UniqueID) || !add("service-account", id, account.Email, account.UniqueID, "") {
			return fail(id)
		}
	}
	// Each readback wraps the resource under its own key with dependencies.
	for _, v := range []struct{ kind, id, key string }{{"compute-firewall-admin", "admin-firewall", "Firewall"}, {"compute-address", "address", "Address"}, {"compute-router", "router", "Router"}} {
		var result struct{ Readback map[string]json.RawMessage }
		var identity teardownComputeIdentity
		if generic(v.id) {
			continue
		}
		if !proof(step(v.id), &result) || json.Unmarshal(result.Readback[v.key], &identity) != nil || !addCompute(v.kind, v.id, identity) {
			return fail(v.id)
		}
	}
	for _, id := range []string{"restore-subnet", "subnet"} {
		var result struct {
			SubnetID string          `json:"subnetId"`
			Subnet   json.RawMessage `json:"subnet"`
		}
		var identity teardownComputeIdentity
		if skip(id, "deployment-subnet-"+operation+"-"+id+".verified.json", "deployment-subnet-"+operation+"-"+id+".intent.json") {
			continue
		}
		if !proof("deployment-subnet-"+operation+"-"+id+".verified.json", &result) || json.Unmarshal(result.Subnet, &identity) != nil || identity.ID != result.SubnetID || !addCompute("compute-subnetwork", id, identity) {
			return fail(id)
		}
	}
	var network struct {
		NetworkID string          `json:"networkId"`
		Network   json.RawMessage `json:"network"`
	}
	var identity teardownComputeIdentity
	if !skip("network", "deployment-network-"+operation+"-network.verified.json", "deployment-network-"+operation+"-network.intent.json") && (!proof("deployment-network-"+operation+"-network.verified.json", &network) || json.Unmarshal(network.Network, &identity) != nil || identity.ID != network.NetworkID || !addCompute("compute-network", "network", identity)) {
		return fail("network")
	}
	return resources, uncertain, nil
}

// teardownComputeIdentity is the incarnation of one Compute resource.
type teardownComputeIdentity struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Created  string `json:"creationTimestamp"`
	Zone     string `json:"zone"`
	Region   string `json:"region"`
	SelfLink string `json:"selfLink"`
}

func (c teardownComputeIdentity) valid() bool {
	return teardownDecimalID.MatchString(c.ID) && networkNamePattern.MatchString(c.Name)
}

// location is the zone or region of a zonal or regional resource, from its
// own readback; global resources have none.
func (c teardownComputeIdentity) location() string {
	for _, v := range []string{c.Zone, c.Region} {
		if v != "" {
			return v[strings.LastIndex(v, "/")+1:]
		}
	}
	for _, marker := range []string{"/zones/", "/regions/"} {
		if _, rest, ok := strings.Cut(c.SelfLink, marker); ok {
			location, _, _ := strings.Cut(rest, "/")
			return location
		}
	}
	return ""
}

// teardownMonitoringInventory returns only alert resources apply itself
// created and recorded as successful; a reused existing channel or
// descriptor has no record and is never selected. In partial mode (a failed
// apply) a monitoring step with an intent but no successful result is
// returned as uncertain, and no alert policy is required.
func teardownMonitoringInventory(directory control.StateDirectory, gate string, partial bool) ([]provision.TeardownResource, []string, error) {
	entries, err := os.ReadDir(directory.Path())
	if err != nil {
		return nil, nil, errTeardownInventory
	}
	byKind := map[string][]provision.TeardownResource{}
	succeeded := map[string]bool{}
	var intents []string
	for _, entry := range entries {
		name := entry.Name()
		base, ok := strings.CutPrefix(name, gate+".")
		if !ok {
			continue
		}
		base, ok = strings.CutSuffix(base, ".json")
		if !ok {
			continue
		}
		if step, isIntent := strings.CutSuffix(base, "-intent"); isIntent && teardownMonitoringRecord.MatchString(step+"-result") {
			intents = append(intents, step)
			continue
		}
		if !teardownMonitoringRecord.MatchString(base) {
			continue
		}
		raw, err := directory.ReadRecord(name, 1<<20)
		var record struct {
			Response struct {
				Name string `json:"name"`
				Type string `json:"type"`
			}
			Succeeded bool
		}
		step := strings.TrimSuffix(base, "-result")
		if err != nil || json.Unmarshal(raw, &record) != nil {
			return nil, nil, errTeardownInventory
		}
		if partial && (!record.Succeeded || record.Response.Name == "") {
			continue
		}
		if !record.Succeeded || record.Response.Name == "" {
			return nil, nil, errTeardownInventory
		}
		succeeded[step] = true
		switch {
		case strings.HasPrefix(step, "monitoring-policy-"):
			byKind["alert-policy"] = append(byKind["alert-policy"], provision.TeardownResource{Kind: "alert-policy", Step: step, Name: record.Response.Name, ID: record.Response.Name[strings.LastIndex(record.Response.Name, "/")+1:]})
		case strings.HasPrefix(step, "monitoring-channel-"):
			byKind["alert-channel"] = append(byKind["alert-channel"], provision.TeardownResource{Kind: "alert-channel", Step: step, Name: record.Response.Name, ID: record.Response.Name[strings.LastIndex(record.Response.Name, "/")+1:]})
		default:
			if record.Response.Type == "" {
				return nil, nil, errTeardownInventory
			}
			byKind["metric-descriptor"] = append(byKind["metric-descriptor"], provision.TeardownResource{Kind: "metric-descriptor", Step: step, Name: record.Response.Name, ID: record.Response.Type})
		}
	}
	var out []provision.TeardownResource
	for _, kind := range []string{"alert-policy", "alert-channel", "metric-descriptor"} {
		group := byKind[kind]
		sort.Slice(group, func(i, j int) bool { return group[i].Step < group[j].Step })
		out = append(out, group...)
	}
	var uncertain []string
	if partial {
		sort.Strings(intents)
		for _, step := range intents {
			if !succeeded[step] {
				uncertain = append(uncertain, step)
			}
		}
	} else if len(byKind["alert-policy"]) == 0 {
		return nil, nil, errTeardownInventory
	}
	return out, uncertain, nil
}

// teardownSecretSteps lists the escrow and application-access secret steps
// recorded by the apply: the four escrow secrets, the CA secret and one secret
// per application profile. In partial mode (a failed apply) a step with only
// an intent is listed too, so the caller can report it as uncertain, and no
// minimum set is required.
func teardownSecretSteps(directory control.StateDirectory, operation string, partial bool) ([]string, error) {
	entries, err := os.ReadDir(directory.Path())
	if err != nil {
		return nil, errTeardownInventory
	}
	steps := []string{}
	for _, entry := range entries {
		name, ok := strings.CutPrefix(entry.Name(), "deployment-")
		if !ok {
			continue
		}
		for _, prefix := range []string{"escrow-", "access-"} {
			id, _, found := strings.Cut(name, "-"+operation+"-")
			recorded := entry.Name() == "deployment-"+id+"-"+operation+"-"+id+".verified.json" || partial && entry.Name() == "deployment-"+id+"-"+operation+"-"+id+".intent.json"
			if found && strings.HasPrefix(id, prefix) && escrowSecretStep(id) && recorded && !slices.Contains(steps, id) {
				steps = append(steps, id)
			}
		}
	}
	sort.Strings(steps)
	if !partial && (!slices.Contains(steps, "access-ca") || len(steps) < 6) {
		return nil, errTeardownInventory
	}
	return steps, nil
}
