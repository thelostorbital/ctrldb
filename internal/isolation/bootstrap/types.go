// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package bootstrap compiles the I/O-free WF-TEST-01 bootstrap plan.
package bootstrap

import (
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const (
	CompiledPlanSchemaV7       = "ctrldb.ctrlboard.dev/wf-test-plan/v7"
	PermissionEvidenceSchemaV3 = "ctrldb.ctrlboard.dev/permission-evidence/v3"
	CompiledPlanSchemaV6       = "ctrldb.ctrlboard.dev/wf-test-plan/v6"
	PermissionEvidenceSchemaV2 = "ctrldb.ctrlboard.dev/permission-evidence/v2"
	WorkflowID                 = isolation.WFTestWorkflowID

	WipeModeTest                 = "test-wipe"
	WipeJobCommand               = "/ctrldb-wipe"
	WipeScheduleUTC              = "0 20 * * *"
	WipeSchedulerTimeZone        = "UTC"
	WipeSchedulerHTTPMethod      = "POST"
	WipeOAuthScope               = "https://www.googleapis.com/auth/cloud-platform"
	WipeRunJobsV2Endpoint        = "https://run.googleapis.com/v2/"
	WipeRecordSchemaV1           = "ctrldb.ctrlboard.dev/test-wipe/v1"
	WipeRecordPrefix             = "test/wipe/"
	WipeFirstRunDisposition      = "first-run-observe-only"
	WipeCreatePolicy             = "sealed-absence-create-only"
	WipeNoAdoptionPolicy         = "forbidden"
	WipeNoUpdatePolicy           = "forbidden"
	WipeCreatedResourceBinding   = "durable-step-result-provider-incarnation"
	WipeAmbiguousOutcomePolicy   = "pause-and-preserve"
	WipeDeletePreconditionPolicy = "provider-incarnation-precondition-required"
)

var (
	ErrInvalidCompileRequest = errors.New("invalid WF-TEST-01 compile request")
	ErrPlanBlocked           = errors.New("WF-TEST-01 plan blocked")
	ErrInvalidCompiledPlan   = errors.New("invalid compiled WF-TEST-01 plan")
)

// CompileRequest contains every decision and observation required to compile
// WF-TEST-01. There are deliberately no mutation defaults.
type CompileRequest struct {
	Configuration      config.HarnessConfiguration
	Preflight          observation.HarnessPreflight
	PlanID             string
	CreatedAt          time.Time
	ExpiresAt          time.Time
	LocalPolicyHash    string
	ApprovedPolicyHash string
	Pricing            PricingEvidence
	Permissions        PermissionEvidence
}

// PricingEvidence is a fresh, externally obtained integer-micro-USD estimate.
// M1-04 validates and binds it but never performs pricing I/O.
type PricingEvidence struct {
	MachineType        string            `json:"machineType"`
	Region             string            `json:"region"`
	Zone               string            `json:"zone"`
	GuestCPUs          int64             `json:"guestCpus"`
	MemoryMiB          int64             `json:"memoryMiB"`
	DiskGiB            int64             `json:"diskGiB"`
	Instances          int64             `json:"instances"`
	LifetimeSeconds    int64             `json:"lifetimeSeconds"`
	Components         PricingComponents `json:"components"`
	EstimatedRunMicros int64             `json:"estimatedRunMicros"`
	Currency           string            `json:"currency"`
	PriceTableDate     string            `json:"priceTableDate"`
	PriceTableRevision string            `json:"priceTableRevision"`
	PriceTableRegions  []string          `json:"priceTableRegions"`
	Sources            []PricingSource   `json:"sources"`
	Schema             string            `json:"schema"`
	Revision           string            `json:"revision"`
	ObservedAt         time.Time         `json:"observedAt"`
	ValidUntil         time.Time         `json:"validUntil"`
}

// PricingComponentEstimate is one independently upward-rounded part of the
// run ceiling. SourceIDs identify the exact official table citations used for
// the amount; Basis makes the bounded usage assumption reviewable.
type PricingComponentEstimate struct {
	AmountMicros int64    `json:"amountMicros"`
	SourceIDs    []string `json:"sourceIds"`
	Basis        string   `json:"basis"`
}

// PricingComponents is the closed M1-09b cost catalog. A struct, rather than
// an open list, makes omission or invention of a component unrepresentable in
// a schema-valid PricingEvidence value.
type PricingComponents struct {
	Compute               PricingComponentEstimate `json:"compute"`
	Disks                 PricingComponentEstimate `json:"disks"`
	CloudNAT              PricingComponentEstimate `json:"cloudNat"`
	Scheduler             PricingComponentEstimate `json:"scheduler"`
	Run                   PricingComponentEstimate `json:"run"`
	Storage               PricingComponentEstimate `json:"storage"`
	Logging               PricingComponentEstimate `json:"logging"`
	TransientVerification PricingComponentEstimate `json:"transientVerification"`
}

// PricingSource is canonical, non-secret provenance for one official source
// used by the exact price table whose bytes are identified by
// PriceTableRevision.
type PricingSource struct {
	ID          string `json:"id"`
	URL         string `json:"url"`
	RetrievedAt string `json:"retrievedAt"`
	Selection   string `json:"selection"`
}

// PermissionRequirement is one exact, resource-scoped IAM proof tuple. The
// condition-context fields are explicit because a parent or project result
// must never be treated as proof for a child resource.
type PermissionRequirement struct {
	StepID           string                   `json:"stepId"`
	Identity         domain.ExecutionIdentity `json:"identity"`
	Principal        string                   `json:"principal"`
	Permission       string                   `json:"permission"`
	ResourceID       string                   `json:"resourceId"`
	FullResourceName string                   `json:"fullResourceName"`
	ResourceName     string                   `json:"resourceName"`
	ResourceType     string                   `json:"resourceType"`
	ResourceService  string                   `json:"resourceService"`
}

// PermissionGrant is one exact positive permission observation. Missing,
// denied, duplicated, reordered, cross-resource, or additional entries make
// the evidence unusable.
type PermissionGrant struct {
	PermissionRequirement
	Granted bool `json:"granted"`
}

// PermissionEvidence binds permission observations to the human, project, and
// freshness window. V2 contains complete positive evidence; V3 is planning-only
// and separates verified project grants from deferred resource requirements.
type PermissionEvidence struct {
	Account    string            `json:"account"`
	Project    string            `json:"project"`
	Schema     string            `json:"schema"`
	Revision   string            `json:"revision"`
	ObservedAt time.Time         `json:"observedAt"`
	ValidUntil time.Time         `json:"validUntil"`
	Grants     []PermissionGrant `json:"grants"`
	// Deferred tuples are requirements, never positive permission evidence.
	Deferred []PermissionRequirement `json:"deferred,omitempty"`
}

// ResourceKind is the closed set of provider objects referenced by M1-04.
type ResourceKind string

const (
	ResourceBucket         ResourceKind = "storage.bucket"
	ResourceNetwork        ResourceKind = "compute.network"
	ResourceSubnetwork     ResourceKind = "compute.subnetwork"
	ResourceRouter         ResourceKind = "compute.router"
	ResourceNAT            ResourceKind = "compute.nat"
	ResourceFirewall       ResourceKind = "compute.firewall"
	ResourceServiceAccount ResourceKind = "iam.service-account"
	ResourceCustomRole     ResourceKind = "iam.custom-role"
	ResourceRunJob         ResourceKind = "run.job"
	ResourceSchedulerJob   ResourceKind = "scheduler.job"
	ResourceControlObject  ResourceKind = "storage.object"
)

// Permanence separates durable harness singletons from future run resources.
type Permanence string

const (
	PermanentSingleton Permanence = "permanent-singleton"
	DisposableRun      Permanence = "disposable-run"
)

// DesiredResource is one exact provider identity and desired-state digest.
// ProviderID and ParentProviderID are identifiers, never arbitrary commands.
type DesiredResource struct {
	ID                      string       `json:"id"`
	Kind                    ResourceKind `json:"kind"`
	Name                    string       `json:"name"`
	Project                 string       `json:"project"`
	Location                string       `json:"location"`
	ProviderID              string       `json:"providerId"`
	ParentProviderID        string       `json:"parentProviderId"`
	Permanence              Permanence   `json:"permanence"`
	DesiredStateFingerprint string       `json:"desiredStateFingerprint"`
}

// HarnessDesiredState preserves all explicit manifest selections needed by
// later typed adapters. Protocol-owned constants are named separately.
type HarnessDesiredState struct {
	Account                string                    `json:"account"`
	Project                string                    `json:"project"`
	Environment            string                    `json:"environment"`
	Region                 string                    `json:"region"`
	Zone                   string                    `json:"zone"`
	CIDR                   string                    `json:"cidr"`
	NamePrefix             string                    `json:"namePrefix"`
	Labels                 map[string]string         `json:"labels"`
	ControlBucket          string                    `json:"controlBucket"`
	AuditBucket            string                    `json:"auditBucket"`
	VPC                    string                    `json:"vpc"`
	Subnet                 string                    `json:"subnet"`
	Router                 string                    `json:"router"`
	NAT                    string                    `json:"nat"`
	IAPFirewall            string                    `json:"iapFirewall"`
	InternalFirewall       string                    `json:"internalFirewall"`
	NodeTag                string                    `json:"nodeTag"`
	OperatorPrincipal      string                    `json:"operatorPrincipal"`
	DestructivePrincipal   string                    `json:"destructivePrincipal"`
	VMPrincipal            string                    `json:"vmPrincipal"`
	WipePrincipal          string                    `json:"wipePrincipal"`
	CIPrincipal            string                    `json:"ciPrincipal"`
	OperatorRole           string                    `json:"operatorRole"`
	DestructiveRole        string                    `json:"destructiveRole"`
	OperatorSupportRole    string                    `json:"operatorSupportRole"`
	DestructiveSupportRole string                    `json:"destructiveSupportRole"`
	SubnetUserRole         string                    `json:"subnetUserRole"`
	IAMIdentities          IAMIdentitiesDesiredState `json:"iamIdentities"`
	WipeRunJob             string                    `json:"wipeRunJob"`
	WipeSchedulerJob       string                    `json:"wipeSchedulerJob"`
	WipeMaxLifetimeSeconds int64                     `json:"wipeMaxLifetimeSeconds"`
	NightlyWipe            NightlyWipeDesiredState   `json:"nightlyWipe"`
	PlanValiditySeconds    int64                     `json:"planValiditySeconds"`
}

// IAMIdentitiesDesiredState is the complete, provider-independent T5
// contract. It serializes every principal, custom-role permission, binding
// member, target, and condition that an owner approves with the plan.
type IAMIdentitiesDesiredState struct {
	CatalogVersion         string                      `json:"catalogVersion"`
	Principals             IAMPrincipalSetDesiredState `json:"principals"`
	Roles                  []IAMRoleDesiredState       `json:"roles"`
	ProjectBindings        []IAMBindingDesiredState    `json:"projectBindings"`
	SubnetBindings         []IAMBindingDesiredState    `json:"subnetBindings"`
	ServiceAccountBindings []IAMBindingDesiredState    `json:"serviceAccountBindings"`
}

// IAMPrincipalDesiredState is one exact IAM member and, when applicable,
// its Policy Troubleshooter email form.
type IAMPrincipalDesiredState struct {
	Role   string `json:"role"`
	Member string `json:"member"`
	Email  string `json:"email,omitempty"`
}

// IAMPrincipalSetDesiredState is the closed T5 principal set.
type IAMPrincipalSetDesiredState struct {
	Project         string                   `json:"project"`
	Human           IAMPrincipalDesiredState `json:"human"`
	CI              IAMPrincipalDesiredState `json:"ci"`
	TestOperator    IAMPrincipalDesiredState `json:"testOperator"`
	TestDestructive IAMPrincipalDesiredState `json:"testDestructive"`
	TestVM          IAMPrincipalDesiredState `json:"testVm"`
	TestWipe        IAMPrincipalDesiredState `json:"testWipe"`
}

// IAMRoleDesiredState is one exact custom-role definition.
type IAMRoleDesiredState struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Stage       string   `json:"stage"`
	Permissions []string `json:"permissions"`
}

// IAMConditionDesiredState is the complete condition attached to one binding.
type IAMConditionDesiredState struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Expression  string `json:"expression"`
}

// IAMBindingDesiredState is one exact target, role, member, and condition.
type IAMBindingDesiredState struct {
	Target    string                    `json:"target"`
	Project   string                    `json:"project"`
	Resource  string                    `json:"resource"`
	Location  string                    `json:"location,omitempty"`
	Role      string                    `json:"role"`
	Member    string                    `json:"member"`
	Condition *IAMConditionDesiredState `json:"condition,omitempty"`
}

// NightlyWipeDesiredState is the complete immutable T7 contract. It is
// provider-independent but intentionally exhaustive: adapters may translate
// these fields to a typed provider request, never supply omitted defaults.
type NightlyWipeDesiredState struct {
	RunJob       WipeRunJobDesiredState    `json:"runJob"`
	Scheduler    WipeSchedulerDesiredState `json:"scheduler"`
	FirstRun     WipeFirstRunProtocol      `json:"firstRun"`
	Compensation WipeCompensationPolicy    `json:"compensation"`
}

type WipeRunJobDesiredState struct {
	ImageReference     string   `json:"imageReference"`
	Command            string   `json:"command"`
	Args               []string `json:"args"`
	TaskCount          int64    `json:"taskCount"`
	Parallelism        int64    `json:"parallelism"`
	MaxRetries         int64    `json:"maxRetries"`
	TaskTimeoutSeconds int64    `json:"taskTimeoutSeconds"`
	CPU                string   `json:"cpu"`
	Memory             string   `json:"memory"`
}

type WipeSchedulerDesiredState struct {
	ScheduleUTC            string `json:"scheduleUtc"`
	TimeZone               string `json:"timeZone"`
	URI                    string `json:"uri"`
	HTTPMethod             string `json:"httpMethod"`
	OAuthServiceAccount    string `json:"oauthServiceAccount"`
	OAuthScope             string `json:"oauthScope"`
	AttemptDeadlineSeconds int64  `json:"attemptDeadlineSeconds"`
	RetryCount             int64  `json:"retryCount"`
}

type WipeFirstRunProtocol struct {
	ExecutionOrder          string `json:"executionOrder"`
	ResultPrefix            string `json:"resultPrefix"`
	ResultSchema            string `json:"resultSchema"`
	ExpectedRunNumber       uint64 `json:"expectedRunNumber"`
	ExpectedDisposition     string `json:"expectedDisposition"`
	ExpectedDeletionCount   int64  `json:"expectedDeletionCount"`
	RequireTerminalSuccess  bool   `json:"requireTerminalSuccess"`
	RequireCreateOnlyResult bool   `json:"requireCreateOnlyResult"`
}

type WipeCompensationPolicy struct {
	CreationPolicy           string   `json:"creationPolicy"`
	AdoptionPolicy           string   `json:"adoptionPolicy"`
	UpdatePolicy             string   `json:"updatePolicy"`
	CreatedResourceBinding   string   `json:"createdResourceBinding"`
	DeleteOrder              []string `json:"deleteOrder"`
	AutomaticDeleteEnabled   bool     `json:"automaticDeleteEnabled"`
	DeletePreconditionPolicy string   `json:"deletePreconditionPolicy"`
	AmbiguousOutcomePolicy   string   `json:"ambiguousOutcomePolicy"`
}

// RunLimits is the exact future disposable-run ceiling recorded by the plan.
type RunLimits struct {
	MaximumMachineType  string `json:"maximumMachineType"`
	MaximumGuestCPUs    int64  `json:"maximumGuestCpus"`
	MaximumMemoryMiB    int64  `json:"maximumMemoryMiB"`
	MaximumDiskGiB      int64  `json:"maximumDiskGiB"`
	MaximumInstances    int64  `json:"maximumInstances"`
	MaximumLifetimeSec  int64  `json:"maximumLifetimeSeconds"`
	MaximumCostMicros   int64  `json:"maximumCostMicros"`
	EstimatedCostMicros int64  `json:"estimatedCostMicros"`
}

// EnvelopeBinding is the immutable handoff M1-05 must embed in the local and
// audit BootstrapEnvelopeV1. Every intent carries this same hash.
type EnvelopeBinding struct {
	WorkflowID          string    `json:"workflowId"`
	PlanID              string    `json:"planId"`
	PlanHash            string    `json:"planHash"`
	Account             string    `json:"account"`
	ManifestHash        string    `json:"manifestHash"`
	ObservationRevision string    `json:"observationRevision"`
	PermissionRevision  string    `json:"permissionRevision"`
	ObservedAt          time.Time `json:"observedAt"`
	ValidUntil          time.Time `json:"validUntil"`
	BindingSHA256       string    `json:"bindingSha256"`
}

// IntentKind is the closed WF-TEST-01 K/T registry.
type IntentKind string

const (
	IntentAuditBootstrap IntentKind = "audit-bootstrap"
	IntentBootstrapOwner IntentKind = "bootstrap-owner-election"
	IntentAuditRetention IntentKind = "audit-retention-lock"
	IntentControlBucket  IntentKind = "control-bucket"
	IntentBootstrapLock  IntentKind = "bootstrap-lock-create"
	IntentLockAdoption   IntentKind = "bootstrap-lock-adopt"
	IntentBucketIAM      IntentKind = "bucket-iam"
	IntentSeedControl    IntentKind = "seed-control"
	IntentLockContinuity IntentKind = "lock-continuity"
	IntentNetwork        IntentKind = "network"
	IntentSubnet         IntentKind = "subnet"
	IntentNAT            IntentKind = "nat"
	IntentFirewall       IntentKind = "firewall"
	IntentIdentities     IntentKind = "identities"
	IntentControlPrefix  IntentKind = "control-prefix"
	IntentNightlyWipe    IntentKind = "nightly-wipe"
	IntentIsolationGate  IntentKind = "isolation-gate"
	IntentLockRelease    IntentKind = "lock-release"
)

// PointOfNoReturnClass is the per-step irreversible-boundary classification.
type PointOfNoReturnClass string

const (
	PONRReversible         PointOfNoReturnClass = "reversible"
	PONRAuditRetentionLock PointOfNoReturnClass = "audit-retention-lock"
	PONRVerificationOnly   PointOfNoReturnClass = "verification-only"
)

// HarnessTransition describes T8's proposed transition. It is review data;
// this package never persists or performs the transition.
type HarnessTransition struct {
	FromBootstrapPhase string `json:"fromBootstrapPhase"`
	FromTestUsability  string `json:"fromTestUsability"`
	ToBootstrapPhase   string `json:"toBootstrapPhase"`
	ToTestUsability    string `json:"toTestUsability"`
}

// StepIntent is a closed, provider-independent mutation or verification
// intent. It contains no command, argv, token, credential, or provider output.
type StepIntent struct {
	StepID                  string                   `json:"stepId"`
	Kind                    IntentKind               `json:"kind"`
	EnvelopeBindingSHA256   string                   `json:"envelopeBindingSha256"`
	ExecutingIdentity       domain.ExecutionIdentity `json:"executingIdentity"`
	ResourceIDs             []string                 `json:"resourceIds"`
	Dependencies            []string                 `json:"dependencies"`
	Preconditions           []string                 `json:"preconditions"`
	Verification            []string                 `json:"verification"`
	Retry                   domain.RetryPolicy       `json:"retry"`
	TimeoutSeconds          int64                    `json:"timeoutSeconds"`
	CancelSafe              bool                     `json:"cancelSafe"`
	Compensation            string                   `json:"compensation"`
	ForwardPermissions      []PermissionRequirement  `json:"forwardPermissions"`
	CompensationPermissions []PermissionRequirement  `json:"compensationPermissions"`
	PointOfNoReturn         PointOfNoReturnClass     `json:"pointOfNoReturn"`
	Transition              *HarnessTransition       `json:"transition,omitempty"`
}

// RiskSummary is the owner-facing non-secret impact summary sealed with the
// plan. The strings are protocol constants, not caller-authored free text.
type RiskSummary struct {
	ExpectedCostCeilingMicros int64    `json:"expectedCostCeilingMicros"`
	EstimatedRunCostMicros    int64    `json:"estimatedRunCostMicros"`
	ExpectedDowntimeSeconds   int64    `json:"expectedDowntimeSeconds"`
	ProductionExposure        string   `json:"productionExposure"`
	PermanentResiduals        []string `json:"permanentResiduals"`
	Risks                     []string `json:"risks"`
	Rollback                  []string `json:"rollback"`
	Compensation              []string `json:"compensation"`
	PointOfNoReturn           string   `json:"pointOfNoReturn"`
}

type compiledPayloadV1 struct {
	Plan                domain.Plan                   `json:"plan"`
	Binding             EnvelopeBinding               `json:"binding"`
	Desired             HarnessDesiredState           `json:"desired"`
	DesiredResources    []DesiredResource             `json:"desiredResources"`
	Limits              RunLimits                     `json:"limits"`
	Pricing             PricingEvidence               `json:"pricing"`
	Permissions         PermissionEvidence            `json:"permissions"`
	CleanupCapabilities []isolation.CleanupCapability `json:"cleanupCapabilities"`
	Intents             []StepIntent                  `json:"intents"`
	Risks               RiskSummary                   `json:"risks"`
}

type compiledWireV1 struct {
	SchemaVersion  string            `json:"schemaVersion"`
	Payload        compiledPayloadV1 `json:"payload"`
	DocumentSHA256 string            `json:"documentSha256"`
}

// CompiledPlan is immutable. Construction and parsing both validate every
// cross-binding before exposing detached values.
type CompiledPlan struct {
	payload      compiledPayloadV1
	documentHash string
	contract     domain.ExecutionContract
}

func (value CompiledPlan) Plan() domain.Plan                           { return clonePlan(value.payload.Plan) }
func (value CompiledPlan) ExecutionContract() domain.ExecutionContract { return value.contract }
func (value CompiledPlan) Binding() EnvelopeBinding                    { return value.payload.Binding }
func (value CompiledPlan) DesiredState() HarnessDesiredState {
	return cloneDesired(value.payload.Desired)
}
func (value CompiledPlan) DesiredResources() []DesiredResource {
	return append([]DesiredResource(nil), value.payload.DesiredResources...)
}
func (value CompiledPlan) Limits() RunLimits { return value.payload.Limits }
func (value CompiledPlan) Pricing() PricingEvidence {
	return clonePricingEvidence(value.payload.Pricing)
}
func (value CompiledPlan) PermissionEvidence() PermissionEvidence {
	return clonePermissionEvidence(value.payload.Permissions)
}
func (value CompiledPlan) CleanupCapabilities() []isolation.CleanupCapability {
	return append([]isolation.CleanupCapability(nil), value.payload.CleanupCapabilities...)
}
func (value CompiledPlan) Intents() []StepIntent { return cloneIntents(value.payload.Intents) }
func (value CompiledPlan) Risks() RiskSummary    { return cloneRisks(value.payload.Risks) }
func (value CompiledPlan) DocumentHash() string  { return value.documentHash }

// RequiresStepPermissionEvidence identifies plans whose initial observations
// explicitly defer resource checks. It exposes no mutable plan state.
func (value CompiledPlan) RequiresStepPermissionEvidence() bool {
	return value.payload.Permissions.Schema == PermissionEvidenceSchemaV3
}
