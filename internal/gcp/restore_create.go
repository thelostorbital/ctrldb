// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errRestoreCreate = errors.New("restore rehearsal resource creation stopped; the environment lock and every record are preserved; investigate and clean up from the records")

// restoreMaxCopyObjects bounds one rehearsal's server-side copy.
const restoreMaxCopyObjects = 20000

// restoreInsert is one single-dispatch creation of a rehearsal resource.
// Exactly one target is set; the intent record carries it verbatim.
type restoreInsert struct {
	Identity   *sdkIdentityInsertTarget `json:"identity,omitempty"`
	HostAccess *sdkHostAccessTarget     `json:"hostAccess,omitempty"`
	Firewall   *sdkFirewallInsertTarget `json:"firewall,omitempty"`
	Address    *sdkAddressInsertTarget  `json:"address,omitempty"`
	Disk       *sdkDiskInsertTarget     `json:"disk,omitempty"`
	Instance   *sdkInstanceInsertTarget `json:"instance,omitempty"`
	Storage    *restoreStorageTarget    `json:"storage,omitempty"`
	// Bootstrap carries only the upload's metadata; the executable bytes come
	// from the operator's release artifacts and never enter the journal.
	Bootstrap *bootstrapObjectTarget `json:"bootstrap,omitempty"`
}

func (i restoreInsert) valid() bool {
	set := 0
	ok := true
	check := func(present bool, valid func() bool) {
		if present {
			set++
			ok = ok && valid()
		}
	}
	check(i.Identity != nil, func() bool { return i.Identity.valid() && i.Identity.ResourceID == "host-identity" })
	check(i.HostAccess != nil, func() bool {
		return i.HostAccess.valid() && (i.HostAccess.Kind == "host-read-role" || i.HostAccess.Kind == "host-read-binding")
	})
	check(i.Firewall != nil, func() bool { return i.Firewall.valid() })
	check(i.Address != nil, func() bool { return i.Address.valid() })
	check(i.Disk != nil, func() bool { return i.Disk.valid() })
	check(i.Instance != nil, func() bool { return i.Instance.valid() && i.Instance.NetworkID != "" })
	check(i.Bootstrap != nil, func() bool { return i.Bootstrap.valid() })
	check(i.Storage != nil, func() bool {
		return i.Storage.valid() && (i.Storage.Kind == "bucket" || i.Storage.Kind == "grant" || i.Storage.Kind == "copy")
	})
	return set == 1 && ok
}

// restoreOperations isolates provider effects so ordering, identity and
// single-dispatch rules are testable without GCP.
type restoreOperations struct {
	now   func() time.Time
	wait  func(context.Context, time.Duration) error
	stage func(string)
	read  func(teardownTarget) (teardownObservation, error)
	// list freshly reads the live objects under the reviewed backup prefix.
	list func() ([]RestoreObject, error)
	// policy reads the current project IAM policy document.
	policy func() ([]byte, error)
	// create proves current ownership, records intent, dispatches the single
	// insertion and records its raw result. It never retries.
	create func(step string, insert restoreInsert) (raw []byte, sent, received time.Time, err error)
	record func(kind string, value any) error
	// requestID returns a fresh idempotency identifier for one insertion.
	requestID func() (string, error)
	// uncertain marks the rehearsal ambiguous, keeping the lock held.
	uncertain func()
}

// restoreCreateStage names the check of a creation step that refused.
func restoreCreateStage(stage string) error { return fmt.Errorf("%w: %s", errRestoreCreate, stage) }

// unidentified refuses a creation that was dispatched and answered but whose
// answer does not identify what was created: it may exist outside the
// cleanup inventory, so the target cannot be proven deleted.
func (o restoreOperations) unidentified() error {
	if o.uncertain != nil {
		o.uncertain()
	}
	return errRestoreCreate
}

func (o restoreOperations) teardown() teardownOperations {
	return teardownOperations{now: o.now, wait: o.wait, stage: o.stage, read: o.read, record: o.record}
}

// restoreRequests are the reviewed creation requests of the isolated target.
type restoreRequests struct {
	identity, bootstrap, role, binding provision.ResourceCreationRequest
	firewall, address                  provision.NetworkCreationRequest
	boot, data                         provision.DiskCreationRequest
	instance                           provision.InstanceCreationRequest
}

// restoreTargetRequests selects the target's own requests from its compiled
// plan, evaluated at the review instant; the shared network, subnets, router
// and every source resource are never part of them.
func restoreTargetRequests(plan provision.Plan, at time.Time) (restoreRequests, error) {
	fail := func() (restoreRequests, error) { return restoreRequests{}, errRestoreCreate }
	var r restoreRequests
	identities, err := plan.IdentityRequests(at)
	if err != nil {
		return fail()
	}
	access, err := plan.HostAccessRequests(at)
	if err != nil {
		return fail()
	}
	network, err := plan.NetworkRequests(at)
	if err != nil {
		return fail()
	}
	pick := func(requests []provision.ResourceCreationRequest, id string, out *provision.ResourceCreationRequest) bool {
		found := 0
		for _, request := range requests {
			if request.ResourceID == id {
				*out = request
				found++
			}
		}
		return found == 1
	}
	if !pick(identities, "host-identity", &r.identity) || !pick(access, "bootstrap-object", &r.bootstrap) || !pick(access, "host-read-role", &r.role) || !pick(access, "host-read-binding", &r.binding) || !pick(network, "admin-firewall", &r.firewall) || !pick(network, "address", &r.address) {
		return fail()
	}
	if r.boot, err = plan.DiskRequest("boot-disk", at); err != nil {
		return fail()
	}
	if r.data, err = plan.DiskRequest("data-disk", at); err != nil {
		return fail()
	}
	if r.instance, err = plan.InstanceRequest(at); err != nil {
		return fail()
	}
	return r, nil
}

// restoreCreateInput is everything one rehearsal creates its target from.
type restoreCreateInput struct {
	base     teardownTarget
	requests restoreRequests
	// network and subnet are the source deployment's own recorded VPC and
	// restore subnet, which the target uses and never changes.
	network, subnet provision.TeardownResource
	account         string
	address         string
	bucket          restoreStorageTarget
	home, prefix    string
	backup          provision.RestoreBackup
	maxCopyBytes    int64
	// executable is the reviewed ctrldb-bootstrap the target VM fetches at
	// first boot; projectNumber binds its upload to the reviewed project.
	executable    []byte
	projectNumber string
}

// restoreTargetState is the verified result of target creation. Inventory
// lists every created resource in creation order, including on failure.
type restoreTargetState struct {
	Inventory        []provision.TeardownResource `json:"inventory"`
	ServiceAccount   string                       `json:"serviceAccount"`
	ServiceAccountID string                       `json:"serviceAccountId"`
	Instance         teardownComputeIdentity      `json:"instance"`
	BootDisk         teardownComputeIdentity      `json:"bootDisk"`
	DataDisk         teardownComputeIdentity      `json:"dataDisk"`
	Firewall         teardownComputeIdentity      `json:"firewall"`
	Copied           []RestoreObject              `json:"copied"`
}

// createRestoreTarget creates the isolated target in dependency order. Each
// resource is dispatched once, its provider operation followed to the end
// and its recorded incarnation observed present twice by numeric ID before
// the next one starts. Any refusal or uncertainty stops; what was created
// stays in the returned inventory and the records for evidence-based cleanup.
func createRestoreTarget(ctx context.Context, ops restoreOperations, in restoreCreateInput) (restoreTargetState, error) {
	var s restoreTargetState
	steps := []struct {
		name string
		run  func() error
	}{
		{"restore-dependencies", func() error { return restoreDependencies(ops, in) }},
		{"restore-identity", func() error { return s.createIdentity(ops, in) }},
		{"restore-bucket", func() error { return s.createBucket(ops, in) }},
		{"restore-copy", func() error { return s.copyBackup(ctx, ops, in) }},
		{"restore-firewall", func() error { return s.createCompute(ctx, ops, in, "restore-firewall") }},
		{"restore-address", func() error { return s.createCompute(ctx, ops, in, "restore-address") }},
		{"restore-boot-disk", func() error { return s.createCompute(ctx, ops, in, "restore-boot-disk") }},
		{"restore-data-disk", func() error { return s.createCompute(ctx, ops, in, "restore-data-disk") }},
		{"restore-dependencies-instance", func() error { return restoreDependencies(ops, in) }},
		{"restore-instance", func() error { return s.createCompute(ctx, ops, in, "restore-instance") }},
		{"restore-bootstrap-object", func() error { return s.uploadBootstrap(ops, in) }},
		{"restore-read-role", func() error { return s.createRole(ops, in) }},
		{"restore-read-binding", func() error { return s.createBinding(ops, in) }},
		{"restore-bucket-grant", func() error { return s.grantBucket(ops, in) }},
	}
	for _, step := range steps {
		if ctx.Err() != nil {
			return s, errRestoreCreate
		}
		ops.stage(step.name)
		if err := step.run(); err != nil {
			// A named check carries its stage after the step's name.
			return s, fmt.Errorf("%w: %s%s", errRestoreCreate, step.name, strings.TrimPrefix(err.Error(), errRestoreCreate.Error()))
		}
	}
	return s, ops.record("restore-target-verified", struct {
		Schema string
		State  restoreTargetState
	}{"RestoreTargetVerifiedV1", s})
}

// restoreObserve requires the recorded incarnation present on two
// consecutive reads and returns the second observation.
func restoreObserve(ops restoreOperations, base teardownTarget, r provision.TeardownResource) (json.RawMessage, error) {
	read, err := teardownReadTarget(base, r)
	if err != nil {
		return nil, err
	}
	var resource json.RawMessage
	for range 2 {
		// The provider reads carry the operation's context, so a stopped
		// operation ends the settle loop at its next read.
		o, err := restoreSettleRead(ops, r, read)
		if err != nil {
			return nil, errRestoreCreate
		}
		current, err := teardownIdentify(r, o)
		if err != nil || !current.present {
			return nil, errRestoreCreate
		}
		if strings.HasPrefix(r.Kind, "compute-") && r.Created != "" {
			var identity teardownComputeIdentity
			if json.Unmarshal(o.Resource, &identity) != nil || !teardownSameTime(identity.Created, r.Created) {
				return nil, errRestoreCreate
			}
		}
		resource = o.Resource
	}
	return resource, nil
}

// restoreSettleRead reads one created resource. A service account this
// operation has just created can also read as missing (404) before IAM serves
// it by ID (live attempt 167, 18 Dec 2026: created 08:23:00, 404 at 08:23:01,
// readable at 08:23:03). Only for an account, a missing answer is re-read
// every teardownPoll until teardownAccountSettleT has passed, as a listed
// refusal already is; any present answer or error is returned as it is. An
// account still missing after the bound stops creation as before.
func restoreSettleRead(ops restoreOperations, r provision.TeardownResource, read teardownTarget) (teardownObservation, error) {
	o, err := teardownSettleRead(context.Background(), ops.now, ops.wait, ops.read, read)
	if r.Kind != "service-account" || ops.now == nil || ops.wait == nil {
		return o, err
	}
	// The attempt count also bounds the loop when the clock does not advance.
	deadline := ops.now().Add(teardownAccountSettleT)
	for i := 0; i < int(teardownAccountSettleT/teardownPoll) && err == nil && !o.Exists && ops.now().Add(teardownPoll).Before(deadline); i++ {
		if ops.wait(context.Background(), teardownPoll) != nil {
			return o, err
		}
		o, err = teardownSettleRead(context.Background(), ops.now, ops.wait, ops.read, read)
	}
	return o, err
}

func restoreDependencies(ops restoreOperations, in restoreCreateInput) error {
	if in.network.Kind != "compute-network" || in.subnet.Kind != "compute-subnetwork" {
		return errRestoreCreate
	}
	for _, r := range []provision.TeardownResource{in.network, in.subnet} {
		if _, err := restoreObserve(ops, in.base, r); err != nil {
			return err
		}
	}
	return nil
}

// verified records one created resource and adds it to the inventory.
func (s *restoreTargetState) verified(ops restoreOperations, step string, r provision.TeardownResource, readback json.RawMessage) error {
	s.Inventory = append(s.Inventory, r)
	return ops.record(step+"-verified", struct {
		Schema   string
		Resource provision.TeardownResource
		Readback json.RawMessage
	}{"RestoreResourceVerifiedV1", r, readback})
}

func (s *restoreTargetState) createIdentity(ops restoreOperations, in restoreCreateInput) error {
	id, err := ops.requestID()
	if err != nil {
		return errRestoreCreate
	}
	target := sdkIdentityInsertTarget{in.base.Account, in.base.Project, "host-identity", id, bytes.Clone(in.requests.identity.Body)}
	raw, _, _, err := ops.create("restore-identity", restoreInsert{Identity: &target})
	if err != nil {
		return errRestoreCreate
	}
	identity, err := parseProvisionedIdentity(raw, target)
	if err != nil || identity.Email != in.account || !iamUniqueIDPattern.MatchString(identity.UniqueID) {
		return ops.unidentified()
	}
	r := provision.TeardownResource{Kind: "service-account", Step: "restore-identity", Name: identity.Email, ID: identity.UniqueID}
	// Inventory first: a created account stays deletable even if its
	// readback fails.
	s.Inventory = append(s.Inventory, r)
	readback, err := restoreObserve(ops, in.base, r)
	if err != nil {
		return err
	}
	s.Inventory = s.Inventory[:len(s.Inventory)-1]
	s.ServiceAccount, s.ServiceAccountID = identity.Email, identity.UniqueID
	return s.verified(ops, "restore-identity", r, readback)
}

func (s *restoreTargetState) createBucket(ops restoreOperations, in restoreCreateInput) error {
	target := in.bucket
	if target.Kind != "bucket" {
		return errRestoreCreate
	}
	raw, _, _, err := ops.create("restore-bucket", restoreInsert{Storage: &target})
	var reply restoreStorageReply
	if err != nil {
		return errRestoreCreate
	}
	if decodeProviderJSON(raw, &reply, false) != nil {
		return ops.unidentified()
	}
	var created struct {
		Name       string      `json:"name"`
		Generation json.Number `json:"generation"`
	}
	if json.Unmarshal(reply.Created, &created) != nil || created.Name != target.Bucket || !teardownDecimalID.MatchString(created.Generation.String()) {
		return ops.unidentified()
	}
	r := provision.TeardownResource{Kind: "bucket", Step: "restore-bucket", Name: created.Name, ID: created.Generation.String()}
	s.Inventory = append(s.Inventory, r)
	readback, err := restoreObserve(ops, in.base, r)
	if err != nil {
		return err
	}
	s.Inventory = s.Inventory[:len(s.Inventory)-1]
	return s.verified(ops, "restore-bucket", r, readback)
}

// copyBackup copies a fresh listing of the backup prefix, which must still
// hold the reviewed backup's metadata generation, into the copy bucket. Each
// object is copied create-only from its exact generation and must arrive with
// the same size and CRC32C.
func (s *restoreTargetState) copyBackup(ctx context.Context, ops restoreOperations, in restoreCreateInput) error {
	if len(s.Inventory) == 0 || s.Inventory[len(s.Inventory)-1].Kind != "bucket" {
		return errRestoreCreate
	}
	objects, err := ops.list()
	if err != nil || len(objects) == 0 || len(objects) > restoreMaxCopyObjects {
		return errRestoreCreate
	}
	var total int64
	reviewed := false
	for _, o := range objects {
		size, err := strconv.ParseInt(o.Size, 10, 64)
		if err != nil || size < 0 || !o.validIn(in.home, in.prefix) {
			return errRestoreCreate
		}
		total += size
		reviewed = reviewed || (o.Name == in.backup.MetadataObject && o.Generation == in.backup.MetadataGeneration)
	}
	if !reviewed || total > in.maxCopyBytes {
		return errRestoreCreate
	}
	if ops.record("restore-copy-listing", struct {
		Schema  string
		Objects []RestoreObject
		Bytes   int64
	}{"RestoreCopyListingV1", objects, total}) != nil {
		return errRestoreCreate
	}
	destination := s.Inventory[len(s.Inventory)-1].Name
	for i, o := range objects {
		if ctx.Err() != nil {
			return errRestoreCreate
		}
		target := restoreStorageTarget{Account: in.base.Account, Project: in.base.Project, Kind: "copy", Bucket: in.home, Prefix: in.prefix, Name: o.Name, Generation: o.Generation, Destination: destination}
		raw, _, _, err := ops.create(fmt.Sprintf("restore-copy-%05d", i+1), restoreInsert{Storage: &target})
		var reply restoreStorageReply
		if err != nil || decodeProviderJSON(raw, &reply, false) != nil || reply.Copy == nil {
			return errRestoreCreate
		}
		c := *reply.Copy
		if !c.validIn(destination, in.prefix) || c.Name != o.Name || c.Size != o.Size || c.CRC32C != o.CRC32C {
			return errRestoreCreate
		}
		s.Copied = append(s.Copied, c)
	}
	return ops.record("restore-copy-verified", struct {
		Schema string
		Copied []RestoreObject
	}{"RestoreCopyVerifiedV1", s.Copied})
}

// restoreComputeKinds maps one compute step to its teardown kind and
// insertion.
var restoreComputeKinds = map[string]string{
	"restore-firewall": "compute-firewall-admin", "restore-address": "compute-address",
	"restore-boot-disk": "compute-disk", "restore-data-disk": "compute-disk", "restore-instance": "compute-instance",
}

func (s *restoreTargetState) createCompute(ctx context.Context, ops restoreOperations, in restoreCreateInput, step string) error {
	id, err := ops.requestID()
	if err != nil {
		return errRestoreCreate
	}
	base, network, subnet := in.base, in.network.ID, in.subnet.ID
	var insert restoreInsert
	var scope, kind = "", restoreComputeKinds[step]
	switch step {
	case "restore-firewall":
		insert.Firewall = &sdkFirewallInsertTarget{base.Account, base.Project, id, network, bytes.Clone(in.requests.firewall.Body)}
	case "restore-address":
		scope = in.requests.address.Region
		insert.Address = &sdkAddressInsertTarget{Account: base.Account, Project: base.Project, Region: scope, RequestID: id, SubnetID: subnet, Body: bytes.Clone(in.requests.address.Body)}
	case "restore-boot-disk", "restore-data-disk":
		request := in.requests.boot
		if step == "restore-data-disk" {
			request = in.requests.data
		}
		scope = request.Zone
		insert.Disk = &sdkDiskInsertTarget{base.Account, base.Project, request.Zone, id, bytes.Clone(request.Body)}
	case "restore-instance":
		scope = in.requests.instance.Zone
		insert.Instance = &sdkInstanceInsertTarget{Account: base.Account, Project: base.Project, Zone: scope, RequestID: id, Body: bytes.Clone(in.requests.instance.Body), NetworkID: network, SubnetID: subnet, BootDiskID: s.BootDisk.ID, DataDiskID: s.DataDisk.ID}
	default:
		return errRestoreCreate
	}
	raw, sent, received, err := ops.create(step, insert)
	if err != nil {
		return errRestoreCreate
	}
	var resourceID, name string
	switch {
	case insert.Firewall != nil:
		v, err := parseFirewallSubmission(raw, *insert.Firewall, sent, received)
		if err != nil {
			return ops.unidentified()
		}
		resourceID, name = v.firewallID, v.firewallName
	case insert.Address != nil:
		v, err := parseAddressSubmission(raw, *insert.Address, sent, received)
		if err != nil {
			return ops.unidentified()
		}
		resourceID, name = v.addressID, v.addressName
	case insert.Disk != nil:
		v, err := parseDiskSubmission(raw, *insert.Disk, sent, received)
		if err != nil {
			return ops.unidentified()
		}
		resourceID, name = v.diskID, v.diskName
	case insert.Instance != nil:
		v, err := parseInstanceSubmission(raw, *insert.Instance, sent, received)
		if err != nil {
			return ops.unidentified()
		}
		resourceID, name = v.instanceID, v.instanceName
	}
	r := provision.TeardownResource{Kind: kind, Step: step, Name: name, ID: resourceID, Location: scope}
	s.Inventory = append(s.Inventory, r)
	readTarget, err := teardownReadTarget(base, r)
	if err != nil {
		return restoreCreateStage("read target")
	}
	// The original insertion operation must finish without error first.
	if err := teardownComputeOperation(ctx, ops.teardown(), base, readTarget, raw); err != nil {
		return restoreCreateStage("operation")
	}
	// Pin creation time from the original numeric target before the two
	// consistency reads. A failed read leaves the provisional inventory entry
	// incomplete; VM and disk cleanup refuses missing incarnation evidence.
	first, err := ops.read(readTarget)
	var initial teardownComputeIdentity
	if err != nil || !first.Exists || json.Unmarshal(first.Resource, &initial) != nil || initial.ID != resourceID || initial.Name != name {
		return restoreCreateStage("first read")
	}
	created, err := time.Parse(time.RFC3339Nano, initial.Created)
	if err != nil || created.Before(sent) || created.After(ops.now()) {
		return restoreCreateStage("creation time")
	}
	r.Created = initial.Created
	s.Inventory[len(s.Inventory)-1] = r
	readback, err := restoreObserve(ops, base, r)
	if err != nil {
		return restoreCreateStage("readback")
	}
	var identity teardownComputeIdentity
	if json.Unmarshal(readback, &identity) != nil || identity.ID != resourceID || identity.Name != name {
		return restoreCreateStage("identity")
	}
	if !s.computeProperties(step, in, readback) {
		return restoreCreateStage("properties")
	}
	switch step {
	case "restore-firewall":
		s.Firewall = identity
	case "restore-boot-disk":
		s.BootDisk = identity
	case "restore-data-disk":
		s.DataDisk = identity
	case "restore-instance":
		s.Instance = identity
	}
	s.Inventory = s.Inventory[:len(s.Inventory)-1]
	return s.verified(ops, step, r, readback)
}

// computeProperties checks the isolation-relevant properties of a created
// compute resource against the review: the address and VM in the restore
// subnet, the VM without an external address and running as the restore
// identity only, and the boot disk from the reviewed image incarnation.
func (s *restoreTargetState) computeProperties(step string, in restoreCreateInput, readback json.RawMessage) bool {
	subnet := "/regions/" + in.requests.address.Region + "/subnetworks/" + in.subnet.Name
	switch step {
	case "restore-address":
		var a struct {
			Address     string `json:"address"`
			AddressType string `json:"addressType"`
			Subnetwork  string `json:"subnetwork"`
		}
		return json.Unmarshal(readback, &a) == nil && a.Address == in.address && a.AddressType == "INTERNAL" && strings.HasSuffix(a.Subnetwork, subnet)
	case "restore-boot-disk":
		var d struct {
			SourceImageID string `json:"sourceImageId"`
		}
		expected := in.requests.boot.ExpectedImage
		return json.Unmarshal(readback, &d) == nil && expected != nil && d.SourceImageID == expected.ID
	case "restore-firewall":
		var f struct {
			TargetServiceAccounts []string `json:"targetServiceAccounts"`
			Direction             string   `json:"direction"`
		}
		return json.Unmarshal(readback, &f) == nil && slices.Equal(f.TargetServiceAccounts, []string{s.ServiceAccount}) && f.Direction == "INGRESS"
	case "restore-instance":
		var vm struct {
			DeletionProtection *bool `json:"deletionProtection"`
			ServiceAccounts    []struct {
				Email string `json:"email"`
			} `json:"serviceAccounts"`
			NetworkInterfaces []struct {
				Subnetwork    string            `json:"subnetwork"`
				NetworkIP     string            `json:"networkIP"`
				AccessConfigs []json.RawMessage `json:"accessConfigs"`
			} `json:"networkInterfaces"`
			Disks []struct {
				Source     string `json:"source"`
				AutoDelete *bool  `json:"autoDelete"`
			} `json:"disks"`
		}
		if json.Unmarshal(readback, &vm) != nil || vm.DeletionProtection == nil || !*vm.DeletionProtection || len(vm.ServiceAccounts) != 1 || vm.ServiceAccounts[0].Email != s.ServiceAccount || len(vm.NetworkInterfaces) != 1 || len(vm.Disks) != 2 {
			return false
		}
		nic := vm.NetworkInterfaces[0]
		if !strings.HasSuffix(nic.Subnetwork, subnet) || nic.NetworkIP != in.address || len(nic.AccessConfigs) != 0 {
			return false
		}
		for i, disk := range []teardownComputeIdentity{s.BootDisk, s.DataDisk} {
			if vm.Disks[i].AutoDelete == nil || *vm.Disks[i].AutoDelete || !strings.HasSuffix(vm.Disks[i].Source, "/disks/"+disk.Name) {
				return false
			}
		}
		return true
	}
	return true
}

// uploadBootstrap places the reviewed ctrldb-bootstrap in the control bucket
// (or adopts the identical object already there) before the read grant lets
// the target VM fetch it. The object stays with the retained control bucket and
// is not part of the target's cleanup inventory.
func (s *restoreTargetState) uploadBootstrap(ops restoreOperations, in restoreCreateInput) error {
	id, err := ops.requestID()
	if err != nil {
		return errRestoreCreate
	}
	var body provision.BootstrapObjectBody
	if json.Unmarshal(in.requests.bootstrap.Body, &body) != nil {
		return errRestoreCreate
	}
	target, err := newBootstrapObjectTarget(in.base.Account, in.base.Project, in.projectNumber, id, body, in.executable)
	if err != nil {
		return errRestoreCreate
	}
	raw, _, _, err := ops.create("restore-bootstrap-object", restoreInsert{Bootstrap: &target})
	if err != nil {
		return errRestoreCreate
	}
	observed, err := parseBootstrapObjectObservation(raw)
	if err != nil || !observed.matches(target) {
		return ops.unidentified()
	}
	return ops.record("restore-bootstrap-object-verified", struct {
		Schema string
		Object bootstrapObjectObservation
	}{"RestoreBootstrapObjectVerifiedV1", observed})
}

func (s *restoreTargetState) createRole(ops restoreOperations, in restoreCreateInput) error {
	id, err := ops.requestID()
	if err != nil {
		return errRestoreCreate
	}
	var body provision.HostReadRoleBody
	if json.Unmarshal(in.requests.role.Body, &body) != nil {
		return errRestoreCreate
	}
	target := sdkHostAccessTarget{Account: in.base.Account, Project: in.base.Project, Kind: "host-read-role", RequestID: id, Body: bytes.Clone(in.requests.role.Body)}
	raw, _, _, err := ops.create("restore-read-role", restoreInsert{HostAccess: &target})
	var role struct {
		Name                string   `json:"name"`
		IncludedPermissions []string `json:"includedPermissions"`
		Deleted             bool     `json:"deleted"`
	}
	name := "projects/" + in.base.Project + "/roles/" + body.RoleID
	if err != nil {
		return errRestoreCreate
	}
	if json.Unmarshal(raw, &role) != nil || role.Name != name || role.Deleted || !sameStringSet(role.IncludedPermissions, body.Role.IncludedPermissions) {
		return ops.unidentified()
	}
	r := provision.TeardownResource{Kind: "iam-role", Step: "restore-read-role", Name: name, ID: name}
	s.Inventory = append(s.Inventory, r)
	readback, err := restoreObserve(ops, in.base, r)
	if err != nil {
		return err
	}
	s.Inventory = s.Inventory[:len(s.Inventory)-1]
	return s.verified(ops, "restore-read-role", r, readback)
}

// createBinding adds the restore identity's conditional host-read binding to
// the current project policy under its etag; every other binding is kept.
func (s *restoreTargetState) createBinding(ops restoreOperations, in restoreCreateInput) error {
	id, err := ops.requestID()
	if err != nil {
		return errRestoreCreate
	}
	var binding provision.HostReadBindingBody
	if json.Unmarshal(in.requests.binding.Body, &binding) != nil || len(binding.Members) != 1 || binding.Members[0] != "serviceAccount:"+s.ServiceAccount {
		return errRestoreCreate
	}
	prior, err := ops.policy()
	if err != nil {
		return errRestoreCreate
	}
	_, wanted, err := hostReadMergedPolicy(in.base.Project, prior, in.requests.binding.Body)
	if err != nil {
		return errRestoreCreate
	}
	body, err := iamRenderPolicyDocument(wanted)
	if err != nil {
		return errRestoreCreate
	}
	target := sdkHostAccessTarget{Account: in.base.Account, Project: in.base.Project, Kind: "host-read-binding", RequestID: id, Body: body, PriorPolicy: bytes.Clone(prior), Binding: bytes.Clone(in.requests.binding.Body)}
	raw, _, _, err := ops.create("restore-read-binding", restoreInsert{HostAccess: &target})
	if err != nil {
		return errRestoreCreate
	}
	result, err := iamParseProjectPolicyResponse(raw)
	if err != nil || result.Version != 3 || !iamEqualPolicyBindings(result, wanted) {
		return ops.unidentified()
	}
	r := provision.TeardownResource{Kind: "project-binding", Step: "restore-read-binding", Name: binding.Role, ID: binding.Members[0]}
	s.Inventory = append(s.Inventory, r)
	readback, err := restoreObserve(ops, in.base, r)
	if err != nil {
		return err
	}
	s.Inventory = s.Inventory[:len(s.Inventory)-1]
	return s.verified(ops, "restore-read-binding", r, readback)
}

// grantBucket gives the restore identity object administration of the copy
// bucket only; PBM's resync rewrites its storage marker there. The grant
// disappears with the bucket.
func (s *restoreTargetState) grantBucket(ops restoreOperations, in restoreCreateInput) error {
	if len(s.Inventory) < 2 || s.ServiceAccount == "" {
		return errRestoreCreate
	}
	target := restoreStorageTarget{Account: in.base.Account, Project: in.base.Project, Kind: "grant", Bucket: in.bucket.Bucket, Member: "serviceAccount:" + s.ServiceAccount}
	raw, _, _, err := ops.create("restore-bucket-grant", restoreInsert{Storage: &target})
	var reply restoreStorageReply
	var policy struct {
		Bindings []struct {
			Role    string   `json:"role"`
			Members []string `json:"members"`
		} `json:"bindings"`
	}
	if err != nil || decodeProviderJSON(raw, &reply, false) != nil || json.Unmarshal(reply.Policy, &policy) != nil {
		return errRestoreCreate
	}
	granted := 0
	for _, b := range policy.Bindings {
		if slices.Contains(b.Members, target.Member) {
			if b.Role != "roles/storage.objectAdmin" {
				return errRestoreCreate
			}
			granted++
		}
	}
	if granted != 1 {
		return errRestoreCreate
	}
	return ops.record("restore-bucket-grant-verified", struct {
		Schema string
		Bucket string
		Member string
		Policy json.RawMessage
	}{"RestoreBucketGrantVerifiedV1", target.Bucket, target.Member, reply.Policy})
}

// restoreCleanupOrder is the dependency order in which the created target is
// deleted: the VM before its disks and address, the binding before its role,
// the copy bucket's objects (the bucket itself is retained), and the identity last.
func restoreCleanupOrder(inventory []provision.TeardownResource) []provision.TeardownResource {
	rank := map[string]int{"restore-instance-protection": -1, "restore-instance": 0, "restore-data-disk": 1, "restore-boot-disk": 2, "restore-address": 3, "restore-firewall": 4, "restore-read-binding": 5, "restore-read-role": 6, "restore-bucket": 7, "restore-identity": 8}
	out := slices.Clone(inventory)
	for _, r := range inventory {
		if r.Kind == "compute-instance" && r.Step == "restore-instance" {
			r.Kind, r.Step = "compute-instance-protection", "restore-instance-protection"
			out = append(out, r)
		}
	}
	// The project deletion guard denies every bucket deletion; the copy bucket
	// is emptied and retained instead (live attempt 138 review, 12 Dec 2026).
	for i := range out {
		if out[i].Step == "restore-bucket" && out[i].Kind == "bucket" {
			out[i].Kind = teardownBucketContents
		}
	}
	slices.SortStableFunc(out, func(a, b provision.TeardownResource) int { return rank[a.Step] - rank[b.Step] })
	return out
}

// sameStringSet reports whether two lists hold the same values in any
// order (the provider normalizes some list orders).
func sameStringSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
