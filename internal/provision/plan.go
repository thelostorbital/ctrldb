// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package provision compiles the single-node deployment workflow independently
// of the disposable harness. Execution remains unavailable until every provider
// and host boundary required by this workflow is implemented and verified.
package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/bootreview"
	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var ErrPlanRejected = errors.New("provisioning plan rejected")

// Resource identifies a desired object. An observation is collision evidence,
// never creation custody; the executor must record authoritative insert results.
type Resource struct {
	ID       string                   `json:"id"`
	Kind     observation.ResourceKind `json:"kind"`
	Name     string                   `json:"name"`
	Project  string                   `json:"project"`
	Location string                   `json:"location"`
	ParentID string                   `json:"parentId,omitempty"`
}

type Step struct {
	ID           string   `json:"id"`
	After        []string `json:"after"`
	Targets      []string `json:"targets"`
	Action       string   `json:"action"`
	Verification string   `json:"verification"`
}

type planWire struct {
	HostExecutor           *HostExecutorReview           `json:"hostExecutor,omitempty"`
	HostAccessRequests     []ResourceCreationRequest     `json:"hostAccessRequests,omitempty"`
	EscrowRequests         []ResourceCreationRequest     `json:"escrowRequests,omitempty"`
	AccessRequests         []ResourceCreationRequest     `json:"accessRequests,omitempty"`
	BackupStorageRequests  []ResourceCreationRequest     `json:"backupStorageRequests,omitempty"`
	HostMetricsRequests    []ResourceCreationRequest     `json:"hostMetricsRequests,omitempty"`
	IdentityRequests       []ResourceCreationRequest     `json:"identityRequests,omitempty"`
	AuditBucketRequest     *AuditBucketCreationRequest   `json:"auditBucketRequest,omitempty"`
	ControlBucketRequest   *ControlBucketCreationRequest `json:"controlBucketRequest,omitempty"`
	NetworkOwnership       string                        `json:"networkOwnership,omitempty"`
	StorageProfiles        []BucketStorageProfile        `json:"storageProfiles,omitempty"`
	ApplicationFirewall    *NetworkCreationRequest       `json:"applicationFirewall,omitempty"`
	NetworkRequests        []NetworkCreationRequest      `json:"networkRequests,omitempty"`
	EvidenceExpiresAt      *time.Time                    `json:"evidenceExpiresAt,omitempty"`
	PublicBootSource       json.RawMessage               `json:"publicBootSource,omitempty"`
	HostInstallation       json.RawMessage               `json:"hostInstallation,omitempty"`
	HostInstallationSHA256 string                        `json:"hostInstallationSha256,omitempty"`
	BootMetadata           json.RawMessage               `json:"bootMetadata,omitempty"`
	InstanceRequest        *InstanceCreationRequest      `json:"instanceRequest,omitempty"`
	DiskRequests           []DiskCreationRequest         `json:"diskRequests,omitempty"`
	BootImage              json.RawMessage               `json:"bootImage,omitempty"`
	WorkflowID             string                        `json:"workflowId"`
	Schema                 string                        `json:"schema"`
	Manifest               json.RawMessage               `json:"manifest"`
	ManifestSHA256         string                        `json:"manifestSha256"`
	Escrow                 json.RawMessage               `json:"escrow,omitempty"`
	EscrowSHA256           string                        `json:"escrowSha256,omitempty"`
	PBMStorage             json.RawMessage               `json:"pbmStorage,omitempty"`
	PBMStorageSHA256       string                        `json:"pbmStorageSha256,omitempty"`
	RecoverySource         json.RawMessage               `json:"recoverySource,omitempty"`
	PricingShape           *observation.MachineType      `json:"pricingShape,omitempty"`
	InventoryRevision      string                        `json:"inventoryRevision"`
	Account                string                        `json:"account"`
	Project                string                        `json:"project"`
	Environment            string                        `json:"environment"`
	CreatedAt              time.Time                     `json:"createdAt"`
	ExpiresAt              time.Time                     `json:"expiresAt"`
	Resources              []Resource                    `json:"resources"`
	Steps                  []Step                        `json:"steps"`
	Blockers               []string                      `json:"blockers"`
	MutationReady          bool                          `json:"mutationReady"`
	DocumentSHA256         string                        `json:"documentSha256"`
}

// Plan is an immutable, expiring review artifact. It exposes no approval or
// mutation capability. Blockers are included in the document hash.
type Plan struct {
	encoded []byte
	// Derived local review data, bound to the exact compiled/imported document.
	// Neither the metadata nor its seal is serialized as provider evidence.
	reviewMetadata []byte
	reviewSeal     [sha256.Size]byte
}

func (p Plan) JSON() []byte { return append([]byte(nil), p.encoded...) }

type Request struct {
	HostExecutor *HostExecutorReview
	// PublicBootSource is saved review data; apply must observe its exact bindings again.
	PublicBootSource json.RawMessage
	// BootMetadata is a saved review receipt, not reconstituted live evidence.
	BootMetadata json.RawMessage
	// BootImage is saved review data; only the CLI provider boundary proves live reads.
	BootImage json.RawMessage
	// RecoverySource is the reviewed second-region backup of a lost environment
	// this deployment starts from; empty for an ordinary, empty deployment.
	RecoverySource json.RawMessage
	Configuration  config.ProvisioningConfiguration
	Inventory      observation.ProvisioningInventory
	Account        string
	Now            time.Time
}

// Compile binds the complete manifest and fresh scoped inventory. Existing
// targets require the separate adoption workflow; this create plan never adopts
// or schedules deletion of them.
func Compile(r Request) (Plan, error) {
	return compile(r, nil)
}

// RestoreTargetResources are the only resources a restore rehearsal creates
// from its derived plan; everything else in that plan belongs to the source
// deployment and already exists.
var RestoreTargetResources = []string{"host-identity", "host-read-role", "admin-firewall", "address", "backup", "data-disk", "boot-disk", "instance"}

// CompileRestoreTarget renders the reviewed requests of an isolated restore
// target from its derived configuration (DeriveRestoreTarget). Only the
// target's own resources must be absent; the shared network, subnets and
// source storage of the deployment exist and are never part of its requests.
func CompileRestoreTarget(r Request) (Plan, error) {
	return compile(r, RestoreTargetResources)
}

func compile(r Request, scope []string) (Plan, error) {
	c, v := r.Configuration, r.Inventory
	if c.Revision() == "" || !v.FreshAt(r.Now) || r.Account == "" || v.Account() != r.Account || v.ManifestSHA256() != c.Revision() || v.Project() != c.Project() || v.Region() != c.Region() || v.Zone() != c.Zone() {
		return Plan{}, rejected("fresh matching account, manifest and inventory required")
	}
	var pricingShape *observation.MachineType
	for _, machine := range v.MachineTypes() {
		if machine.Name == c.MachineType() && machine.Zone == c.Zone() && !machine.Deprecated {
			selected := machine
			pricingShape = &selected
		}
	}
	if pricingShape == nil {
		return Plan{}, rejected("selected machine type is unavailable or deprecated")
	}
	resources, err := desiredResources(c)
	if err != nil {
		return Plan{}, err
	}
	checked := resources
	if scope != nil {
		checked = nil
		for _, resource := range resources {
			if slices.Contains(scope, resource.ID) {
				checked = append(checked, resource)
			}
		}
		if len(checked) != len(scope) {
			return Plan{}, rejected("restore target resources")
		}
	}
	if err := validateNewResourceNames(c, checked, v); err != nil {
		return Plan{}, err
	}
	if err := validateApplicationIdentities(c, v); err != nil {
		return Plan{}, err
	}
	if err := validateBackupPolicyIdentities(c, v); err != nil {
		return Plan{}, err
	}
	expires := v.ValidUntil().UTC()
	if len(r.RecoverySource) > 0 {
		source, err := ParseRecoverySource(r.RecoverySource)
		if err != nil {
			return Plan{}, err
		}
		if scope != nil || r.Now.UTC().Before(source.CreatedAt) || !r.Now.UTC().Before(source.ValidUntil) {
			return Plan{}, rejected("recovery source is not current; review it again")
		}
	}
	if len(r.BootImage) > 0 {
		request, err := BootImageRequest(c, r.Account)
		if err != nil {
			return Plan{}, err
		}
		until, err := bootreview.InspectImage(r.BootImage, request, r.Now.UTC())
		if err != nil {
			return Plan{}, rejected("boot image review")
		}
		if until.Before(expires) {
			expires = until
		}
	}
	if len(r.PublicBootSource) > 0 {
		request, err := BootImageRequest(c, r.Account)
		if err != nil {
			return Plan{}, err
		}
		until, err := bootreview.InspectPublicSource(r.PublicBootSource, request, r.BootImage, r.Now.UTC())
		if err != nil {
			return Plan{}, rejected("public boot source review")
		}
		if until.Before(expires) {
			expires = until
		}
	}
	if len(r.BootMetadata) > 0 {
		until, err := bootreview.InspectMetadata(r.BootMetadata, r.Account, c.Project(), c.Zone(), r.Now.UTC())
		if err != nil {
			return Plan{}, rejected("boot metadata review")
		}
		if until.Before(expires) {
			expires = until
		}
	}
	return encodeReview(c, resources, r.Account, v.Revision(), r.Now.UTC(), expires, r.BootImage, r.BootMetadata, r.PublicBootSource, false, true, true, true, true, true, true, true, true, true, true, true, true, true, pricingShape, r.HostExecutor, r.RecoverySource)
}

func encodeReview(c config.ProvisioningConfiguration, resources []Resource, account, inventory string, created, expires time.Time, image, metadata, source json.RawMessage, legacy, networkReview, applicationReview, storageReview, networkOwnership, subnetOwnership, controlReview, auditReview, premiumTier, routerOwnership, addressOwnership, identityReview, firewallOwnership, hostAccessReview bool, pricingShape *observation.MachineType, executor *HostExecutorReview, recovery json.RawMessage) (Plan, error) {
	planExpires := created.Add(c.PlanValidity())
	if legacy {
		planExpires = expires
	}
	if pricingShape != nil {
		path := "projects/" + c.Project() + "/zones/" + c.Zone() + "/machineTypes/" + c.MachineType()
		if pricingShape.Name != c.MachineType() || pricingShape.Zone != c.Zone() || pricingShape.Deprecated || pricingShape.GuestCPUs <= 0 || pricingShape.MemoryMiB <= 0 || (pricingShape.ProviderID != path && pricingShape.ProviderID != "https://www.googleapis.com/compute/v1/"+path && pricingShape.ProviderID != "https://compute.googleapis.com/compute/v1/"+path) {
			return Plan{}, rejected("reviewed pricing machine shape")
		}
	}
	wire := planWire{
		PricingShape:     pricingShape,
		PublicBootSource: append(json.RawMessage(nil), source...),
		BootMetadata:     append(json.RawMessage(nil), metadata...),
		BootImage:        append(json.RawMessage(nil), image...),
		Schema:           "ProvisioningPlanV1", WorkflowID: domain.ProvisioningWorkflowID, Manifest: c.Manifest().JSON(), ManifestSHA256: c.Revision(), InventoryRevision: inventory,
		Account: account, Project: c.Project(), Environment: c.Environment(), CreatedAt: created, ExpiresAt: planExpires,
		Resources: resources, Steps: deploymentSteps(len(recovery) > 0), RecoverySource: append(json.RawMessage(nil), recovery...),
		Blockers: []string{
			"fresh exact creation and dispatch permission proofs are required",
			"global bucket name availability requires authoritative creation preconditions",
			"resolved OS image and verified MongoDB/PBM/host-executor pins are required",
			"complete cost estimate and approved spending bounds are required",
			"complete indirect-resource identities for IAM bindings, secrets, monitoring, copies and restore targets are required",
			"safe creation custody and cleanup paths must cover every generated resource",
			"deployment execution and end-to-end acceptance are not yet available",
		},
	}
	if len(recovery) > 0 {
		if legacy {
			return Plan{}, rejected("recovery source in a legacy plan")
		}
		if err := admitRecoverySource(c, resources, account, created, recovery); err != nil {
			return Plan{}, err
		}
	}
	if !legacy {
		wire.Schema = "ProvisioningPlanV2"
		wire.EvidenceExpiresAt = &expires
	}
	if len(metadata) == 0 {
		wire.Blockers = append(wire.Blockers, "fresh inherited boot metadata review is required")
	}
	if storageReview {
		profiles, err := renderBucketStorageProfiles(resources)
		if err != nil {
			return Plan{}, err
		}
		wire.StorageProfiles = profiles
	}
	if controlReview {
		request, err := renderControlBucketRequest(c, resources, account, inventory, created)
		if err != nil {
			return Plan{}, err
		}
		wire.ControlBucketRequest = &request
	}
	if auditReview {
		request, err := renderAuditBucketRequest(c, resources, account, inventory, created)
		if err != nil {
			return Plan{}, err
		}
		wire.AuditBucketRequest = &request
	}
	var identityInputs deploymentResourceWire
	if json.Unmarshal(c.Manifest().JSON(), &identityInputs) != nil {
		return Plan{}, rejected("identity projection")
	}
	labels, err := config.ExpectedLabels(c.Environment(), c.Manifest().Identity().Metadata.Class)
	if err != nil {
		return Plan{}, rejected("identity namespace")
	}
	accountID, _, _ := strings.Cut(identityInputs.Spec.PBM.Replication.TransferServiceAccount, "@")
	if config.ValidateGeneratedResource(config.GeneratedResource{Name: accountID, Labels: labels}, c.Environment(), c.Manifest().Identity().Metadata.Class) != nil {
		wire.Blockers = append(wire.Blockers, "DR transfer identity must use the environment's reserved namespace before creation")
	}
	if len(image) > 0 {
		disks, err := renderDiskRequests(c, account, image, created)
		if err != nil {
			return Plan{}, err
		}
		wire.DiskRequests = disks
	}
	if len(image) > 0 && executor == nil {
		wire.Blockers = append(wire.Blockers, "the reviewed ctrldb-bootstrap pin is required to render the VM's first-boot announcement")
	}
	if len(image) > 0 && executor != nil {
		announcement, err := bootAnnouncement(c, account, inventory, created, executor.BootstrapSHA256)
		if err != nil {
			return Plan{}, err
		}
		instance, err := renderInstanceRequest(c, wire.DiskRequests)
		if err != nil {
			return Plan{}, err
		}
		var body instanceInsertBody
		if json.Unmarshal(instance.Body, &body) != nil {
			return Plan{}, rejected("bootstrap instance body")
		}
		body.Metadata.Items = append(body.Metadata.Items, instanceMetadataItem{"startup-script", announcement})
		instance.Body, err = json.Marshal(body)
		if err != nil {
			return Plan{}, rejected("bootstrap instance encoding")
		}
		instance.RequiredRevalidations = append(instance.RequiredRevalidations, "reviewed first-boot producer (pinned ctrldb-bootstrap fetched from the control bucket) on a fresh trusted image before any untrusted workload; original numeric VM serial port 4 announcement")
		wire.InstanceRequest = instance
	}
	if executor != nil {
		if !executor.valid() {
			return Plan{}, rejected("host executor review")
		}
		copy := *executor
		wire.HostExecutor = &copy
	}
	installation, installationErr := host.RenderProvisionedInstallation(c)
	if installationErr != nil {
		wire.Blockers = append(wire.Blockers, "host installation settings are outside the supported candidate profile")
	} else {
		wire.HostInstallation, wire.HostInstallationSHA256 = installation.JSON(), installation.SHA256()
	}
	// Include the exact keyless storage document in the review and its digest.
	// An unsupported host/storage profile remains visibly blocked; it must not
	// be silently rewritten or discovered only after billable host creation.
	storage, storageErr := host.RenderProvisionedPBMStorage(c)
	if storageErr != nil {
		wire.Blockers = append(wire.Blockers, "manifest host or PBM storage settings are outside the supported provisioned profile")
	} else {
		wire.PBMStorage, wire.PBMStorageSHA256 = storage.JSON(), storage.SHA256()
	}
	escrow, escrowErr := host.RenderProvisionedEscrow(c)
	if escrowErr != nil {
		wire.Blockers = append(wire.Blockers, "host escrow requires enabled explicit environment-scoped sinks and a supported add-only writer role")
	} else {
		wire.Escrow, wire.EscrowSHA256 = escrow.JSON(), escrow.SHA256()
		for i := range wire.Steps {
			if wire.Steps[i].ID == "secure-host-stack" {
				wire.Steps[i].Targets = append(wire.Steps[i].Targets, "escrow-writer")
				for _, secret := range escrow.Secrets() {
					wire.Steps[i].Targets = append(wire.Steps[i].Targets, "escrow-"+secret.Key)
				}
			}
		}
	}
	if networkReview {
		// This correlation marker binds creation metadata to the review context.
		// It is not creation custody, session exclusivity, or deletion authority.
		if networkOwnership {
			context, err := json.Marshal(struct {
				Manifest, Account, Inventory string
				Created                      time.Time
			}{c.Revision(), account, inventory, created})
			if err != nil {
				return Plan{}, rejected("network ownership context")
			}
			digest := sha256.Sum256(context)
			wire.NetworkOwnership = "ctrldb-provision/v1 review=" + hex.EncodeToString(digest[:])
		}
		subnetMarker := ""
		if subnetOwnership {
			if wire.NetworkOwnership == "" {
				return Plan{}, rejected("subnet ownership requires reviewed network context")
			}
			subnetMarker = wire.NetworkOwnership
		}
		routerMarker := ""
		if routerOwnership {
			if wire.NetworkOwnership == "" {
				return Plan{}, rejected("router ownership requires reviewed network context")
			}
			routerMarker = wire.NetworkOwnership
		}
		addressMarker := ""
		if addressOwnership {
			if wire.NetworkOwnership == "" {
				return Plan{}, rejected("address ownership requires reviewed network context")
			}
			addressMarker = wire.NetworkOwnership
		}
		firewallMarker := ""
		if firewallOwnership {
			if wire.NetworkOwnership == "" {
				return Plan{}, rejected("firewall ownership requires reviewed network context")
			}
			firewallMarker = wire.NetworkOwnership
		}
		requests, err := renderNetworkRequests(c, wire.NetworkOwnership, subnetMarker, routerMarker, addressMarker, firewallMarker, premiumTier)
		if err != nil {
			return Plan{}, err
		}
		wire.NetworkRequests = requests
	}
	if identityReview {
		var err error
		wire.IdentityRequests, err = renderIdentityRequests(resources, wire.NetworkOwnership)
		if err != nil {
			return Plan{}, err
		}
	}
	if hostAccessReview && wire.InstanceRequest != nil {
		var err error
		wire.HostAccessRequests, err = renderHostAccessRequests(c, wire.NetworkOwnership, executor.BootstrapSHA256)
		if err != nil {
			return Plan{}, err
		}
		if len(wire.Escrow) != 0 {
			wire.EscrowRequests, err = renderEscrowRequests(c, wire.NetworkOwnership)
			if err != nil {
				return Plan{}, err
			}
			// Application access continues the escrow chain; an unsupported
			// profile is a visible blocker, never silently omitted access.
			if requests, accessErr := renderAccessRequests(c, wire.NetworkOwnership); accessErr == nil {
				wire.AccessRequests = requests
			} else {
				wire.Blockers = append(wire.Blockers, "application access requires logged vpc-app profiles with scoped non-system databases and distinct same-project service accounts")
			}
		}
		if len(wire.PBMStorage) != 0 {
			// Unsupported protection stays a visible review blocker; it is never
			// silently downgraded to unprotected backup storage.
			if requests, backupErr := renderBackupStorageRequests(c, wire.NetworkOwnership); backupErr == nil {
				wire.BackupStorageRequests = requests
				// Health alerts depend on host-published metrics; the writer
				// grant is reviewed with the protection it reports on.
				wire.HostMetricsRequests, err = renderHostMetricsRequests(c, wire.NetworkOwnership)
				if err != nil {
					return Plan{}, err
				}
			} else {
				wire.Blockers = append(wire.Blockers, "protected backup storage requires deny protection, a separate DR region and bucket, versioned DR retention of at least 60 days, a distinct transfer identity and a whole-hour copy schedule of 1h to 24h")
			}
		}
	}
	if applicationReview {
		request, err := renderApplicationFirewall(c)
		if err != nil {
			return Plan{}, err
		}
		wire.ApplicationFirewall = request
	}
	encoded, err := json.Marshal(wire)
	if err != nil {
		return Plan{}, rejected("canonical plan encoding")
	}
	digest := sha256.Sum256(encoded)
	wire.DocumentSHA256 = hex.EncodeToString(digest[:])
	encoded, err = json.Marshal(wire)
	if err != nil || len(encoded) > MaxPlanBytes {
		return Plan{}, rejected("canonical plan encoding")
	}
	reviewMetadata, err := makePlanReviewMetadata(c, wire)
	if err != nil {
		return Plan{}, err
	}
	return Plan{encoded: encoded, reviewMetadata: reviewMetadata, reviewSeal: sealPlanReview(encoded, reviewMetadata)}, nil
}

type deploymentResourceWire struct {
	Spec struct {
		Host struct {
			NetworkTag string `json:"networkTag"`
		} `json:"host"`
		Control struct {
			StateBucket string `json:"stateBucket"`
			AuditBucket string `json:"auditBucket"`
		} `json:"control"`
		PBM struct {
			Bucket      string `json:"bucket"`
			Replication struct {
				DRBucket               string   `json:"drBucket"`
				TransferServiceAccount string   `json:"transferServiceAccount"`
				Regions                []string `json:"regions"`
			} `json:"replication"`
			Verification struct {
				Network struct {
					Subnet string `json:"subnet"`
				} `json:"network"`
			} `json:"verification"`
		} `json:"pbm"`
	} `json:"spec"`
}

func desiredResources(c config.ProvisioningConfiguration) ([]Resource, error) {
	var wire deploymentResourceWire
	if err := json.Unmarshal(c.Manifest().JSON(), &wire); err != nil {
		return nil, rejected("manifest resource projection")
	}
	if len(wire.Spec.PBM.Replication.Regions) != 1 {
		return nil, rejected("one explicit independent DR region is required")
	}
	if wire.Spec.PBM.Replication.Regions[0] == c.Region() {
		return nil, rejected("DR copy must use an independent region")
	}
	labels, err := config.ExpectedLabels(c.Environment(), c.Manifest().Identity().Metadata.Class)
	if err != nil {
		return nil, rejected("generated namespace")
	}
	boot, adminFirewall, appFirewall := c.Instance()+"-boot", c.Instance()+"-iap", c.Instance()+"-app"
	for _, name := range []string{boot, adminFirewall, appFirewall} {
		if err := config.ValidateGeneratedResource(config.GeneratedResource{Name: name, Labels: labels}, c.Environment(), c.Manifest().Identity().Metadata.Class); err != nil {
			return nil, rejected("derived resource name exceeds supported namespace or length")
		}
	}
	makeResource := func(id string, kind observation.ResourceKind, name, location string) Resource {
		return Resource{ID: id, Kind: kind, Name: name, Project: c.Project(), Location: location}
	}
	resources := []Resource{
		makeResource("audit", observation.ResourceBucket, wire.Spec.Control.AuditBucket, c.Region()),
		makeResource("control", observation.ResourceBucket, wire.Spec.Control.StateBucket, c.Region()),
		makeResource("host-identity", observation.ResourceServiceAccount, c.HostServiceAccount(), "global"),
		makeResource("host-read-role", observation.ResourceCustomRole, HostReadRoleID(c), "global"),
		makeResource("transfer-identity", observation.ResourceServiceAccount, wire.Spec.PBM.Replication.TransferServiceAccount, "global"),
		makeResource("network", observation.ResourceNetwork, c.Network(), "global"),
		makeResource("subnet", observation.ResourceSubnetwork, c.Subnet(), c.Region()),
		makeResource("restore-subnet", observation.ResourceSubnetwork, wire.Spec.PBM.Verification.Network.Subnet, c.Region()),
		makeResource("router", observation.ResourceRouter, c.Router(), c.Region()),
		makeResource("nat", observation.ResourceNAT, c.NAT(), c.Region()),
		makeResource("admin-firewall", observation.ResourceFirewall, adminFirewall, "global"),
		makeResource("application-firewall", observation.ResourceFirewall, appFirewall, "global"),
		makeResource("address", observation.ResourceAddress, c.AddressName(), c.Region()),
		makeResource("backup", observation.ResourceBucket, wire.Spec.PBM.Bucket, c.Region()),
		makeResource("dr-backup", observation.ResourceBucket, wire.Spec.PBM.Replication.DRBucket, wire.Spec.PBM.Replication.Regions[0]),
		makeResource("data-disk", observation.ResourceDisk, c.DataDisk(), c.Zone()),
		makeResource("boot-disk", observation.ResourceDisk, boot, c.Zone()),
		makeResource("instance", observation.ResourceInstance, c.Instance(), c.Zone()),
	}
	if escrow, err := host.RenderProvisionedEscrow(c); err == nil {
		resources = append(resources, makeResource("escrow-writer", observation.ResourceCustomRole, escrow.RoleID(), "global"))
		for _, secret := range escrow.Secrets() {
			name := strings.TrimPrefix(secret.Name, "projects/"+c.Project()+"/secrets/")
			resources = append(resources, makeResource("escrow-"+secret.Key, observation.ResourceSecret, name, "global"))
		}
	}
	for i := range resources {
		switch resources[i].ID {
		case "subnet", "restore-subnet", "router", "admin-firewall", "application-firewall":
			resources[i].ParentID = "network"
		case "nat":
			resources[i].ParentID = "router"
		case "address", "instance":
			resources[i].ParentID = "subnet"
		}
	}
	return resources, nil
}

func rejected(reason string) error { return fmt.Errorf("%w: %s", ErrPlanRejected, reason) }

// Reuse planning's exact new-resource collision rules during read-only pricing.
// Unrelated project inventory is not an input to the projected machine/disks.
func validateNewResourceNames(c config.ProvisioningConfiguration, resources []Resource, v observation.ProvisioningInventory) error {
	seen := make(map[string]bool)
	for _, target := range resources {
		scope := target.Location
		if target.Kind == observation.ResourceBucket {
			scope = "global"
		}
		key := string(target.Kind) + "/" + scope + "/" + target.Name
		if seen[key] {
			return rejected("desired resource identities collide")
		}
		seen[key] = true
		for _, existing := range v.Resources() {
			if target.Kind == observation.ResourceNAT && !strings.HasSuffix(existing.ProviderID, "/routers/"+c.Router()+"/nats/"+target.Name) {
				continue
			}
			if existing.Kind == target.Kind && existing.Name == target.Name && (existing.Location == target.Location || target.Kind == observation.ResourceBucket) {
				return rejected("a target already exists; explicit adoption is required")
			}
		}
		if target.Kind == observation.ResourceSubnetwork {
			if err := validateNewSubnetRange(c, target, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// Subnet insertion refuses a range that overlaps any subnet range in the
// project, in any network or region, primary or secondary. Refuse it here so
// the plan fails before anything is created instead of at the subnet step.
func validateNewSubnetRange(c config.ProvisioningConfiguration, target Resource, v observation.ProvisioningInventory) error {
	cidr := c.NetworkCIDR()
	if target.ID == "restore-subnet" {
		restore, err := restoreSubnetSpec(c)
		if err != nil {
			return err
		}
		cidr = restore.CIDR
	}
	wanted, err := netip.ParsePrefix(cidr)
	if err != nil {
		return rejected("planned subnet range is invalid")
	}
	for _, existing := range v.SubnetRanges() {
		prefix, err := netip.ParsePrefix(existing.CIDR)
		if err != nil || prefix.Overlaps(wanted) {
			return rejected("planned subnet range " + cidr + " overlaps existing project subnet " + existing.Name + " (" + existing.CIDR + "); choose a free range")
		}
	}
	return nil
}
