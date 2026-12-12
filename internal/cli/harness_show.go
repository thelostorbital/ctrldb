// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/redact"
)

// PacketSchemaV5 names the component-priced, exact-IAM owner-facing packet.
const PacketSchemaV5 = "WFTestApplyPacketV5"

// Packet is the owner-facing review packet rendered from a saved plan. It is
// derived only from the sealed plan; it contains no credential, token, or
// provider output.
type Packet struct {
	Schema        string                              `json:"schema"`
	GeneratedAt   time.Time                           `json:"generatedAt"`
	ApprovalReady bool                                `json:"approvalReady"`
	Blockers      []string                            `json:"blockers"`
	Plan          PacketPlan                          `json:"plan"`
	Resources     []PacketResource                    `json:"resources"`
	Steps         []PacketStep                        `json:"steps"`
	Buckets       PacketBuckets                       `json:"controlPlane"`
	Cost          PacketCost                          `json:"cost"`
	Production    PacketProduction                    `json:"productionImpact"`
	Recovery      PacketRecovery                      `json:"interruptionAndRecovery"`
	IAMIdentities bootstrap.IAMIdentitiesDesiredState `json:"iamIdentities"`
	NightlyWipe   bootstrap.NightlyWipeDesiredState   `json:"nightlyWipe"`
	Hashes        PacketHashes                        `json:"hashes"`
}

type PacketPlan struct {
	PlanID        string    `json:"planId"`
	WorkflowID    string    `json:"workflowId"`
	Project       string    `json:"project"`
	Region        string    `json:"region"`
	Zone          string    `json:"zone"`
	Environment   string    `json:"environment"`
	Account       string    `json:"account"`
	ApprovalClass string    `json:"approvalClass"`
	CreatedAt     time.Time `json:"createdAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
	Expired       bool      `json:"expired"`
}

type PacketResource struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Project     string `json:"project"`
	Location    string `json:"location"`
	ProviderID  string `json:"providerId"`
	Permanence  string `json:"permanence"`
	Fingerprint string `json:"desiredStateFingerprint"`
}

type PacketStep struct {
	ID                      string             `json:"id"`
	Kind                    string             `json:"kind"`
	Identity                string             `json:"executingIdentity"`
	Resources               []string           `json:"resources"`
	Permissions             []PacketPermission `json:"permissions"`
	CompensationPermissions []PacketPermission `json:"compensationPermissions"`
	MaxAttempts             uint32             `json:"maxAttempts"`
	TimeoutSeconds          int64              `json:"timeoutSeconds"`
	CancelSafe              bool               `json:"cancelSafe"`
	Verification            []string           `json:"verification"`
	Compensation            string             `json:"compensation"`
	PointOfNoReturn         string             `json:"pointOfNoReturn"`
}

type PacketPermission struct {
	Identity         string `json:"identity"`
	Principal        string `json:"principal"`
	Permission       string `json:"permission"`
	ResourceID       string `json:"resourceId"`
	FullResourceName string `json:"fullResourceName"`
	ResourceName     string `json:"resourceName"`
	ResourceType     string `json:"resourceType"`
	ResourceService  string `json:"resourceService"`
	Decision         string `json:"decision"`
}

type PacketBuckets struct {
	AuditBucket                string `json:"auditBucket"`
	ControlBucket              string `json:"controlBucket"`
	RetentionLockIrreversible  bool   `json:"retentionLockIrreversible"`
	PointOfNoReturn            string `json:"pointOfNoReturn"`
	PointOfNoReturnStep        string `json:"pointOfNoReturnStep"`
	PointOfNoReturnTrigger     string `json:"pointOfNoReturnTrigger"`
	BootstrapPhaseTransition   string `json:"bootstrapPhaseTransition"`
	PreT8AdmissionBlockade     string `json:"preT8AdmissionBlockade"`
	PermanentControlPlaneState bool   `json:"permanentControlPlaneState"`
}

type PacketCost struct {
	EstimatedRunUSD    string                    `json:"estimatedRunUSD"`
	Components         PacketCostComponents      `json:"components"`
	CeilingUSD         string                    `json:"ceilingUSD"`
	PriceTableDate     string                    `json:"priceTableDate"`
	PriceTableRevision string                    `json:"priceTableRevision"`
	PriceTableRegions  []string                  `json:"priceTableRegions"`
	Sources            []bootstrap.PricingSource `json:"sources"`
	MaximumMachineType string                    `json:"maximumMachineType"`
	MaximumInstances   int64                     `json:"maximumInstances"`
	MaximumDiskGiB     int64                     `json:"maximumDiskGiB"`
	MaximumLifetimeSec int64                     `json:"maximumLifetimeSeconds"`
	PermanentResiduals []string                  `json:"permanentResiduals"`
}

type PacketCostComponents struct {
	Compute               PacketCostComponent `json:"compute"`
	Disks                 PacketCostComponent `json:"disks"`
	CloudNAT              PacketCostComponent `json:"cloudNat"`
	Scheduler             PacketCostComponent `json:"scheduler"`
	Run                   PacketCostComponent `json:"run"`
	Storage               PacketCostComponent `json:"storage"`
	Logging               PacketCostComponent `json:"logging"`
	TransientVerification PacketCostComponent `json:"transientVerification"`
}

type PacketCostComponent struct {
	AmountUSD string   `json:"amountUSD"`
	Basis     string   `json:"basis"`
	SourceIDs []string `json:"sourceIds"`
}

type PacketProduction struct {
	ExpectedDowntimeSeconds int64    `json:"expectedDowntimeSeconds"`
	Exposure                string   `json:"exposure"`
	Protection              []string `json:"protection"`
	Statement               string   `json:"statement"`
}

type PacketRecovery struct {
	Risks        []string `json:"risks"`
	Rollback     []string `json:"rollback"`
	Compensation []string `json:"compensation"`
	Teardown     string   `json:"teardown"`
	Resume       string   `json:"resume"`
}

type PacketHashes struct {
	PlanV1Hash          string `json:"planV1Hash"`
	DocumentSHA256      string `json:"documentSha256"`
	EnvelopeBinding     string `json:"envelopeBindingSha256"`
	ManifestHash        string `json:"manifestHash"`
	ObservationRevision string `json:"observationRevision"`
	PermissionRevision  string `json:"permissionRevision"`
	ImageReference      string `json:"imageReference"`
	EnvelopeHash        string `json:"bootstrapEnvelopeHash"`
}

func (run *invocation) showPlan(args []string) int {
	set := newFlagSet("test-harness show-plan", run.stderr)
	asJSON := set.Bool("json", false, "emit the WFTestApplyPacketV5 JSON packet")
	if err := set.Parse(args); err != nil || set.NArg() != 1 {
		run.usage()
		return ExitUsage
	}
	encoded, err := os.ReadFile(set.Arg(0))
	if err != nil {
		run.errorf("read plan: %v", err)
		return ExitError
	}
	plan, err := bootstrap.ParseCompiledPlan(encoded)
	if err != nil {
		run.errorf("saved plan rejected: %v", err)
		return ExitStalePlan
	}
	now, err := run.sampleTime(time.Time{})
	if err != nil {
		run.errorf("cannot evaluate plan lifetime: %v", err)
		return ExitPreconditionFailed
	}
	packet := BuildPacket(plan, now)
	if *asJSON {
		return run.emitJSON(packet)
	}
	for _, line := range RenderPacket(packet) {
		if _, err := fmt.Fprintln(run.stdout, line); err != nil {
			return ExitError
		}
	}
	return ExitOK
}

func (run *invocation) emitJSON(packet any) int {
	raw, err := json.MarshalIndent(packet, "", "  ")
	if err != nil {
		run.errorf("encode packet: %v", err)
		return ExitError
	}
	if _, err := fmt.Fprintln(run.stdout, redact.SanitizeJSON(raw).String()); err != nil {
		return ExitError
	}
	return ExitOK
}

// BuildPacket derives the section 6 packet from a sealed plan. The envelope
// hash is produced by the M1-05 writer at apply time and is reported absent.
func BuildPacket(plan bootstrap.CompiledPlan, now time.Time) Packet {
	reviewed := plan.Plan()
	desired := plan.DesiredState()
	limits := plan.Limits()
	pricing := plan.Pricing()
	risks := plan.Risks()
	contract := plan.ExecutionContract()
	packet := Packet{
		Schema: PacketSchemaV5, GeneratedAt: now, ApprovalReady: false,
		Blockers: []string{
			"BootstrapEnvelopeV2 has not been sealed, so its immutable hash is absent",
			automaticDeletionBlocker + "; " + applyIntegrationBlocker,
		},
		Plan: PacketPlan{
			PlanID: reviewed.PlanID, WorkflowID: reviewed.WorkflowID, Project: reviewed.ProjectID, Region: desired.Region, Zone: desired.Zone,
			Environment: reviewed.Environment, Account: reviewed.Principal, ApprovalClass: "AP-3 " + reviewed.ApprovalClass.String(),
			CreatedAt: reviewed.CreatedAt, ExpiresAt: reviewed.ExpiresAt, Expired: !now.Before(reviewed.ExpiresAt),
		},
		Buckets: PacketBuckets{
			AuditBucket: desired.AuditBucket, ControlBucket: desired.ControlBucket, RetentionLockIrreversible: true,
			PointOfNoReturn: risks.PointOfNoReturn, PointOfNoReturnStep: contract.PointOfNoReturn(),
			PointOfNoReturnTrigger:     string(contract.PointOfNoReturnTrigger()),
			BootstrapPhaseTransition:   "T8 success persists pending/unusable -> open/usable as one compare-and-swap; failure keeps pending/unusable",
			PreT8AdmissionBlockade:     "until T8 passes only this approved envelope's steps and their recorded compensation are admitted; TEST-I, TEST-D, and unrelated mutations are refused",
			PermanentControlPlaneState: true,
		},
		Cost: PacketCost{
			EstimatedRunUSD: microsToUSD(limits.EstimatedCostMicros), CeilingUSD: microsToUSD(limits.MaximumCostMicros),
			Components: PacketCostComponents{
				Compute: packetCostComponent(pricing.Components.Compute), Disks: packetCostComponent(pricing.Components.Disks),
				CloudNAT: packetCostComponent(pricing.Components.CloudNAT), Scheduler: packetCostComponent(pricing.Components.Scheduler),
				Run: packetCostComponent(pricing.Components.Run), Storage: packetCostComponent(pricing.Components.Storage),
				Logging:               packetCostComponent(pricing.Components.Logging),
				TransientVerification: packetCostComponent(pricing.Components.TransientVerification),
			},
			PriceTableDate: pricing.PriceTableDate, PriceTableRevision: pricing.PriceTableRevision,
			PriceTableRegions:  append([]string(nil), pricing.PriceTableRegions...),
			Sources:            append([]bootstrap.PricingSource(nil), pricing.Sources...),
			MaximumMachineType: limits.MaximumMachineType,
			MaximumInstances:   limits.MaximumInstances, MaximumDiskGiB: limits.MaximumDiskGiB, MaximumLifetimeSec: limits.MaximumLifetimeSec,
			PermanentResiduals: risks.PermanentResiduals,
		},
		Production: PacketProduction{
			ExpectedDowntimeSeconds: reviewed.Downtime.ExpectedSeconds, Exposure: string(reviewed.Exposure),
			Protection: textStrings(reviewed.Protection),
			Statement:  "no production database downtime; no production firewall rule or route is created, changed, or deleted; every mutation targets the reserved disposable namespace or the permanent control-plane buckets",
		},
		Recovery: PacketRecovery{
			Risks: risks.Risks, Rollback: risks.Rollback, Compensation: risks.Compensation,
			Teardown: "WF-TEST-01 --teardown (AP-4) may delete only the recorded harness resources; the control and audit buckets are permanent",
			Resume:   "interruption pauses at the current durable boundary; resume rediscovers live state before continuing; unknown outcomes are never guessed",
		},
		IAMIdentities: desired.IAMIdentities,
		NightlyWipe:   desired.NightlyWipe,
		Hashes: PacketHashes{
			PlanV1Hash: reviewed.PlanHash, DocumentSHA256: plan.DocumentHash(), EnvelopeBinding: plan.Binding().BindingSHA256,
			ManifestHash: plan.Binding().ManifestHash, ObservationRevision: plan.Binding().ObservationRevision,
			PermissionRevision: plan.Binding().PermissionRevision, ImageReference: desired.NightlyWipe.RunJob.ImageReference,
			EnvelopeHash: "",
		},
	}
	for _, resource := range plan.DesiredResources() {
		packet.Resources = append(packet.Resources, PacketResource{
			ID: resource.ID, Kind: string(resource.Kind), Name: resource.Name, Project: resource.Project, Location: resource.Location,
			ProviderID: resource.ProviderID, Permanence: string(resource.Permanence), Fingerprint: resource.DesiredStateFingerprint,
		})
	}
	for _, intent := range plan.Intents() {
		packet.Steps = append(packet.Steps, PacketStep{
			ID: intent.StepID, Kind: string(intent.Kind), Identity: string(intent.ExecutingIdentity),
			Resources: intent.ResourceIDs, Permissions: packetForwardPermissions(intent.ForwardPermissions, plan.PermissionEvidence()),
			CompensationPermissions: packetPermissions(intent.CompensationPermissions), MaxAttempts: intent.Retry.MaxAttempts,
			TimeoutSeconds: intent.TimeoutSeconds, CancelSafe: intent.CancelSafe, Verification: intent.Verification,
			Compensation: intent.Compensation, PointOfNoReturn: string(intent.PointOfNoReturn),
		})
	}
	if len(plan.PermissionEvidence().Deferred) != 0 {
		packet.Blockers = append(packet.Blockers, "resource permission checks remain deferred; exact positive evidence is required before dispatch")
	}
	return packet
}

func packetCostComponent(component bootstrap.PricingComponentEstimate) PacketCostComponent {
	return PacketCostComponent{
		AmountUSD: microsToUSD(component.AmountMicros), Basis: component.Basis,
		SourceIDs: append([]string(nil), component.SourceIDs...),
	}
}

func packetForwardPermissions(requirements []bootstrap.PermissionRequirement, evidence bootstrap.PermissionEvidence) []PacketPermission {
	result := packetPermissions(requirements)
	for i, requirement := range requirements {
		for _, grant := range evidence.Grants {
			if grant.PermissionRequirement == requirement && grant.Granted {
				result[i].Decision = "allow"
			}
		}
		for _, pending := range evidence.Deferred {
			if pending == requirement {
				result[i].Decision = "deferred"
			}
		}
	}
	return result
}

func packetPermissions(requirements []bootstrap.PermissionRequirement) []PacketPermission {
	result := make([]PacketPermission, 0, len(requirements))
	for _, requirement := range requirements {
		result = append(result, PacketPermission{
			Identity: string(requirement.Identity), Principal: requirement.Principal, Permission: requirement.Permission,
			ResourceID: requirement.ResourceID, FullResourceName: requirement.FullResourceName,
			ResourceName: requirement.ResourceName, ResourceType: requirement.ResourceType,
			ResourceService: requirement.ResourceService, Decision: "requires-proof",
		})
	}
	return result
}

func renderPermission(permission PacketPermission) string {
	return fmt.Sprintf(
		"%s %s %s %s @ %s [resourceId=%s, resource.name=%s, resource.type=%s, resource.service=%s]",
		permission.Identity, permission.Principal, permission.Permission, permission.Decision,
		permission.FullResourceName, permission.ResourceID, permission.ResourceName,
		permission.ResourceType, permission.ResourceService,
	)
}

func renderPermissions(permissions []PacketPermission) string {
	result := make([]string, len(permissions))
	for index, permission := range permissions {
		result[index] = renderPermission(permission)
	}
	return strings.Join(result, "; ")
}

func textStrings(values []redact.Text) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, value.String())
	}
	return result
}

func microsToUSD(micros int64) string {
	return fmt.Sprintf("USD %d.%06d", micros/1_000_000, micros%1_000_000)
}

// RenderPacket produces the human review text in the fixed section 6 order.
// Every line passes through the redaction boundary.
func RenderPacket(packet Packet) []string {
	lines := make([]string, 0, 128)
	add := func(format string, values ...any) {
		lines = append(lines, redact.Sanitize(fmt.Sprintf(format, values...)).String())
	}
	status := "valid"
	if packet.Plan.Expired {
		status = "EXPIRED (a new plan is required before apply)"
	}
	add("WF-TEST-01 apply packet · NOT APPROVAL-READY · plan %s · %s · %s", packet.Plan.PlanID, packet.Plan.ApprovalClass, status)
	for _, blocker := range packet.Blockers {
		add("blocker: %s", blocker)
	}
	add("project %s · region %s · zone %s · environment %s (disposable) · account %s", packet.Plan.Project, packet.Plan.Region, packet.Plan.Zone, packet.Plan.Environment, packet.Plan.Account)
	add("created %s · expires %s · generated %s", packet.Plan.CreatedAt.Format(time.RFC3339), packet.Plan.ExpiresAt.Format(time.RFC3339), packet.GeneratedAt.Format(time.RFC3339))
	add("")
	add("1. Resources (every permanent and disposable resource, location, desired fingerprint)")
	for _, resource := range packet.Resources {
		fingerprint := resource.Fingerprint
		if len(fingerprint) > 16 {
			fingerprint = fingerprint[:16]
		}
		add("   %-24s %-22s %-14s %-11s %s  fp %s", resource.ID, resource.Kind, resource.Location, resource.Permanence, resource.Name, fingerprint)
	}
	add("   IAM bindings: k3 bucket IAM, t5 conditional project bindings, t6 control-prefix bindings (see step verification below)")
	add("")
	add("2. Identities, exact T5 IAM desired state, and permission decisions")
	add("   IAM catalog %s", packet.IAMIdentities.CatalogVersion)
	for _, principal := range []bootstrap.IAMPrincipalDesiredState{
		packet.IAMIdentities.Principals.Human, packet.IAMIdentities.Principals.CI,
		packet.IAMIdentities.Principals.TestOperator, packet.IAMIdentities.Principals.TestDestructive,
		packet.IAMIdentities.Principals.TestVM, packet.IAMIdentities.Principals.TestWipe,
	} {
		add("   principal %-16s %s", principal.Role, principal.Member)
	}
	for _, role := range packet.IAMIdentities.Roles {
		add("   role %s · %s · %s · %s · permissions %s", role.ID, role.Title, role.Stage, role.Description, strings.Join(role.Permissions, ","))
	}
	for _, group := range [][]bootstrap.IAMBindingDesiredState{
		packet.IAMIdentities.ProjectBindings, packet.IAMIdentities.SubnetBindings, packet.IAMIdentities.ServiceAccountBindings,
	} {
		for _, binding := range group {
			condition := "unconditioned"
			if binding.Condition != nil {
				condition = binding.Condition.Title + " · " + binding.Condition.Description + " · " + binding.Condition.Expression
			}
			location := "global"
			if binding.Location != "" {
				location = binding.Location
			}
			add("   binding %s/%s · project %s · location %s · role %s · member %s · %s", binding.Target, binding.Resource, binding.Project, location, binding.Role, binding.Member, condition)
		}
	}
	for _, step := range packet.Steps {
		add("   %-18s as %-6s %s", step.ID, step.Identity, renderPermissions(step.Permissions))
		if len(step.CompensationPermissions) != 0 {
			add("   %-18s rollback %s", "", renderPermissions(step.CompensationPermissions))
		}
	}
	add("")
	add("3. Control and audit buckets and the irreversible retention lock")
	add("   audit bucket %s · control bucket %s · permanent control-plane state", packet.Buckets.AuditBucket, packet.Buckets.ControlBucket)
	add("   point of no return: step %s (%s) — %s", packet.Buckets.PointOfNoReturnStep, packet.Buckets.PointOfNoReturnTrigger, packet.Buckets.PointOfNoReturn)
	add("   %s", packet.Buckets.PreT8AdmissionBlockade)
	add("   %s", packet.Buckets.BootstrapPhaseTransition)
	add("")
	add("4. Cost")
	add("   estimated disposable run %s · approved ceiling %s · price table %s · revision %s", packet.Cost.EstimatedRunUSD, packet.Cost.CeilingUSD, packet.Cost.PriceTableDate, packet.Cost.PriceTableRevision)
	add("   table regions: %s", strings.Join(packet.Cost.PriceTableRegions, ","))
	for _, source := range packet.Cost.Sources {
		add("   source %s · %s · retrieved %s · %s", source.ID, source.URL, source.RetrievedAt, source.Selection)
	}
	for _, component := range []struct {
		name string
		item PacketCostComponent
	}{
		{"Compute", packet.Cost.Components.Compute}, {"disks", packet.Cost.Components.Disks},
		{"Cloud NAT", packet.Cost.Components.CloudNAT}, {"Scheduler", packet.Cost.Components.Scheduler},
		{"Run", packet.Cost.Components.Run}, {"Storage", packet.Cost.Components.Storage},
		{"logging", packet.Cost.Components.Logging}, {"transient verification", packet.Cost.Components.TransientVerification},
	} {
		add("   %-22s %s · %s · sources %s", component.name, component.item.AmountUSD, component.item.Basis, strings.Join(component.item.SourceIDs, ","))
	}
	add("   caps: %s · %d instances · %d GiB disk · %d s lifetime", packet.Cost.MaximumMachineType, packet.Cost.MaximumInstances, packet.Cost.MaximumDiskGiB, packet.Cost.MaximumLifetimeSec)
	add("   permanent residuals (Cloud NAT, retained audit data, control bucket): %s", strings.Join(packet.Cost.PermanentResiduals, "; "))
	add("")
	add("5. Immutable nightly wipe")
	add("   image %s", packet.NightlyWipe.RunJob.ImageReference)
	add("   command %s %s", packet.NightlyWipe.RunJob.Command, strings.Join(packet.NightlyWipe.RunJob.Args, " "))
	add("   task count %d · parallelism %d · retries %d · timeout %ds · CPU %s · memory %s", packet.NightlyWipe.RunJob.TaskCount, packet.NightlyWipe.RunJob.Parallelism, packet.NightlyWipe.RunJob.MaxRetries, packet.NightlyWipe.RunJob.TaskTimeoutSeconds, packet.NightlyWipe.RunJob.CPU, packet.NightlyWipe.RunJob.Memory)
	add("   scheduler %s %s · %s · OAuth %s · deadline %ds · retries %d", packet.NightlyWipe.Scheduler.ScheduleUTC, packet.NightlyWipe.Scheduler.TimeZone, packet.NightlyWipe.Scheduler.URI, packet.NightlyWipe.Scheduler.OAuthScope, packet.NightlyWipe.Scheduler.AttemptDeadlineSeconds, packet.NightlyWipe.Scheduler.RetryCount)
	add("   first run: %s · run %d · %s · deletions %d · create-only result under %s", packet.NightlyWipe.FirstRun.ExecutionOrder, packet.NightlyWipe.FirstRun.ExpectedRunNumber, packet.NightlyWipe.FirstRun.ExpectedDisposition, packet.NightlyWipe.FirstRun.ExpectedDeletionCount, packet.NightlyWipe.FirstRun.ResultPrefix)
	add("   compensation: adoption %s · update %s · automatic delete %t · order %s · ambiguous outcome %s", packet.NightlyWipe.Compensation.AdoptionPolicy, packet.NightlyWipe.Compensation.UpdatePolicy, packet.NightlyWipe.Compensation.AutomaticDeleteEnabled, strings.Join(packet.NightlyWipe.Compensation.DeleteOrder, " then "), packet.NightlyWipe.Compensation.AmbiguousOutcomePolicy)
	add("")
	add("6. Production impact")
	add("   downtime %d s · exposure %s", packet.Production.ExpectedDowntimeSeconds, packet.Production.Exposure)
	add("   %s", packet.Production.Statement)
	for _, item := range packet.Production.Protection {
		add("   protection: %s", item)
	}
	add("")
	add("7. Interruption, resume, compensation, teardown, residuals")
	add("   %s", packet.Recovery.Resume)
	for _, item := range packet.Recovery.Rollback {
		add("   rollback: %s", item)
	}
	for _, item := range packet.Recovery.Compensation {
		add("   compensation: %s", item)
	}
	for _, step := range packet.Steps {
		add("   %-18s retry ≤%d · timeout %ds · cancel-safe %t · %s · %s", step.ID, step.MaxAttempts, step.TimeoutSeconds, step.CancelSafe, step.PointOfNoReturn, step.Compensation)
	}
	for _, item := range packet.Recovery.Risks {
		add("   risk: %s", item)
	}
	add("   %s", packet.Recovery.Teardown)
	add("")
	add("8. Immutable hashes")
	add("   PlanV1 %s", packet.Hashes.PlanV1Hash)
	add("   document %s", packet.Hashes.DocumentSHA256)
	add("   envelope binding %s", packet.Hashes.EnvelopeBinding)
	add("   manifest %s", packet.Hashes.ManifestHash)
	add("   observation %s · permissions %s", packet.Hashes.ObservationRevision, packet.Hashes.PermissionRevision)
	add("   image %s", packet.Hashes.ImageReference)
	if packet.Hashes.EnvelopeHash == "" {
		add("   bootstrap envelope: absent (approval blocked)")
	} else {
		add("   bootstrap envelope: %s", packet.Hashes.EnvelopeHash)
	}
	add("")
	add("apply: %s", LiveApplyRefusal)
	return lines
}
