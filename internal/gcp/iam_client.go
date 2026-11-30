// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

const (
	iamMaxCommandTimeout = defaultSDKCallTimeout
	iamStdoutLimit       = 8 << 20
	iamStderrLimit       = 64 << 10
	iamEtagAttempts      = 5
	iamDocumentMode      = os.FileMode(0o600)
)

// ErrIAMRejected is the sentinel every IAMError unwraps to.
var ErrIAMRejected = errors.New("gcp iam request rejected")

var (
	iamSHA256Pattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	iamOperationIDPattern = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
)

// IAMFailureKind classifies why an IAM operation stopped.
type IAMFailureKind string

const (
	IAMFailureInvalid       IAMFailureKind = "invalid"
	IAMFailureAuthorization IAMFailureKind = "authorization"
	IAMFailureProcess       IAMFailureKind = "process"
	IAMFailureSchema        IAMFailureKind = "schema"
	IAMFailureConflict      IAMFailureKind = "conflict"
	IAMFailureDrift         IAMFailureKind = "drift"
	IAMFailureVerification  IAMFailureKind = "verification"
)

// IAMError carries a classification and the schema or field that failed. It
// never carries provider output.
type IAMError struct {
	kind   IAMFailureKind
	source string
}

func (failure *IAMError) Error() string {
	if failure == nil || failure.source == "" {
		return "gcp iam operation failed"
	}
	return "gcp iam operation failed: " + string(failure.kind) + " " + failure.source
}

func (failure *IAMError) Unwrap() error { return ErrIAMRejected }

// Kind returns the failure classification.
func (failure *IAMError) Kind() IAMFailureKind {
	if failure == nil {
		return ""
	}
	return failure.kind
}

func iamError(kind IAMFailureKind, source string) error { return &IAMError{kind: kind, source: source} }

// IAMClientOptions mirrors ReadClientOptions and adds the run-owned scratch
// directory that holds the transient role and policy documents gcloud reads.
type IAMClientOptions struct {
	// GoogleCredentialsFile explicitly selects Go permission observations.
	// Empty retains the SDK transport; a selected reader never falls back.
	GoogleCredentialsFile string
	GcloudPath            string
	SearchPath            string
	Home                  string
	CloudSDKConfig        string
	Locale                string
	CommandTimeout        time.Duration
	ScratchDirectory      string
	Clock                 func() time.Time
}

// IAMClient exposes only typed WF-TEST-01 identity operations. It has no
// generic command, key, impersonation, or arbitrary-policy method.
type IAMClient struct {
	googleIdentity *googleIdentityReader
	runner         runner.Runner
	executable     string
	environment    []runner.EnvironmentVariable
	commandTimeout time.Duration
	scratch        string
	clock          func() time.Time
}

// IAMTarget binds T5 to the explicit approving-human account and immutable
// validated harness configuration.
type IAMTarget struct {
	Account       string
	Configuration config.HarnessConfiguration
}

// ApplyVerifiedClaim is the T5 lifecycle gateway. The caller cannot restate
// an authorization, intent, desired resource, role, or binding.
func (client *IAMClient) ApplyVerifiedClaim(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	envelope control.BootstrapEnvelopeV2,
	target IAMTarget,
) (IAMIdentitiesRecord, error) {
	if client == nil {
		return IAMIdentitiesRecord{}, iamError(IAMFailureInvalid, "client")
	}
	execution, err := bindVerifiedClaim(claim, envelope, target.Account)
	if err != nil {
		return IAMIdentitiesRecord{}, iamError(IAMFailureAuthorization, "verified claim")
	}
	if execution.intent.Kind != bootstrap.IntentIdentities || execution.intent.StepID != "t5-identities" {
		return IAMIdentitiesRecord{}, iamError(IAMFailureAuthorization, "verified claim kind")
	}
	if !bootstrap.HarnessDesiredStateMatches(execution.desired, target.Configuration, target.Account) {
		return IAMIdentitiesRecord{}, iamError(IAMFailureInvalid, "verified claim target")
	}
	desired, err := iamDesiredIdentitiesFromPlan(target.Configuration, target.Account, execution.desired.IAMIdentities)
	if err != nil {
		return IAMIdentitiesRecord{}, iamError(IAMFailureInvalid, "verified claim target")
	}
	authorization := IAMMutationAuthorization{
		PlanDocumentSHA256: claim.Record.PlanDocumentSHA256, PlanV1Hash: claim.Record.PlanV1Hash,
		EnvelopeBindingSHA256: claim.Record.EnvelopeBindingSHA256, OperationID: claim.Record.OperationID,
		StepID: claim.Record.StepID, Attempt: claim.Record.Attempt,
		ClaimGeneration: claim.Ref.Descriptor.Generation, ExecutingIdentity: claim.Record.ExecutingIdentity,
		ObservationRevision: claim.Record.ObservationRevision, ObservedAt: claim.Record.ObservedAt,
		ValidUntil: claim.Record.ObservationValidUntil, AuthorizationValidUntil: execution.validUntil,
		Now: client.clock().UTC(),
	}
	return client.ApplyIdentities(ctx, authorization, execution.intent, desired)
}

func iamDesiredIdentitiesFromPlan(
	configuration config.HarnessConfiguration,
	humanAccount string,
	planned bootstrap.IAMIdentitiesDesiredState,
) (IAMIdentitiesDesired, error) {
	if planned.CatalogVersion != IAMCatalogVersion {
		return IAMIdentitiesDesired{}, iamError(IAMFailureInvalid, "planned IAM catalog")
	}
	principal := func(value bootstrap.IAMPrincipalDesiredState) IAMPrincipal {
		return IAMPrincipal{Role: IAMPrincipalRole(value.Role), Member: value.Member, Email: value.Email}
	}
	converted := IAMIdentitiesDesired{
		Principals: IAMPrincipalSet{
			Project: planned.Principals.Project, Human: principal(planned.Principals.Human), CI: principal(planned.Principals.CI),
			TestOperator: principal(planned.Principals.TestOperator), TestDestructive: principal(planned.Principals.TestDestructive),
			TestVM: principal(planned.Principals.TestVM), TestWipe: principal(planned.Principals.TestWipe),
		},
		Roles:                  make([]IAMRoleDefinition, len(planned.Roles)),
		ProjectBindings:        iamBindingsFromPlan(planned.ProjectBindings),
		SubnetBindings:         iamBindingsFromPlan(planned.SubnetBindings),
		ServiceAccountBindings: iamBindingsFromPlan(planned.ServiceAccountBindings),
	}
	for index, role := range planned.Roles {
		converted.Roles[index] = IAMRoleDefinition{
			ID: role.ID, Title: role.Title, Description: role.Description, Stage: role.Stage,
			Permissions: append([]string(nil), role.Permissions...),
		}
	}
	expected, err := iamDesiredIdentities(configuration, humanAccount)
	if err != nil || !iamEqualDesiredIdentities(converted, expected) {
		return IAMIdentitiesDesired{}, iamError(IAMFailureInvalid, "planned IAM desired state")
	}
	expected.configuration = configuration
	return expected, nil
}

func iamBindingsFromPlan(values []bootstrap.IAMBindingDesiredState) []IAMBindingSpec {
	result := make([]IAMBindingSpec, len(values))
	for index, value := range values {
		var condition *IAMCondition
		if value.Condition != nil {
			condition = &IAMCondition{
				Title: value.Condition.Title, Description: value.Condition.Description, Expression: value.Condition.Expression,
			}
		}
		result[index] = IAMBindingSpec{
			Target: IAMBindingTarget(value.Target), Project: value.Project, Resource: value.Resource,
			Location: value.Location, Role: value.Role, Member: value.Member, Condition: condition,
		}
	}
	return result
}

// NewIAMClient seals gcloud into the process boundary exactly as
// NewReadClient does. It accepts no runner, argv, or environment injection.
func NewIAMClient(options IAMClientOptions) (*IAMClient, error) {
	if options.GoogleCredentialsFile != "" && !filepath.IsAbs(options.GoogleCredentialsFile) {
		return nil, iamError(IAMFailureInvalid, "Google credentials selection")
	}
	if options.CommandTimeout <= 0 || options.CommandTimeout > iamMaxCommandTimeout || options.Clock == nil {
		return nil, iamError(IAMFailureInvalid, "client options")
	}
	if options.Locale != "C.UTF-8" && options.Locale != "en_US.UTF-8" {
		return nil, iamError(IAMFailureInvalid, "client options")
	}
	if err := iamValidateScratchDirectory(options.ScratchDirectory); err != nil {
		return nil, err
	}
	environment := []runner.EnvironmentVariable{
		{Name: "PATH", Value: options.SearchPath},
		{Name: "HOME", Value: options.Home},
		{Name: "CLOUDSDK_CONFIG", Value: options.CloudSDKConfig},
		{Name: "CLOUDSDK_CORE_DISABLE_PROMPTS", Value: "1"},
		{Name: "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING", Value: "1"},
		{Name: "NO_COLOR", Value: "1"},
		{Name: "LC_ALL", Value: options.Locale},
	}
	boundary, err := newProcessBoundary(options.GcloudPath, environment)
	if err != nil {
		return nil, iamError(IAMFailureInvalid, "process boundary")
	}
	var identity *googleIdentityReader
	if options.GoogleCredentialsFile != "" {
		identity = newGoogleIdentityReader(options.GoogleCredentialsFile)
	}
	return &IAMClient{
		googleIdentity: identity,
		runner:         &iamSDKBoundary{runtime: storageSDKBoundary{process: boundary, request: runner.Request{Executable: options.GcloudPath, Environment: append([]runner.EnvironmentVariable(nil), environment...), Timeout: options.CommandTimeout, StdoutLimitBytes: iamStdoutLimit, StderrLimitBytes: iamStderrLimit}}}, executable: options.GcloudPath, environment: append([]runner.EnvironmentVariable(nil), environment...),
		commandTimeout: options.CommandTimeout, scratch: options.ScratchDirectory, clock: options.Clock,
	}, nil
}

func iamValidateScratchDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return iamError(IAMFailureInvalid, "scratch directory")
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return iamError(IAMFailureInvalid, "scratch directory")
	}
	return nil
}

// IAMMutationAuthorization carries the uniform board fields the central
// gateway derives from the approved plan, durable claim, and fresh
// observation. Every entry point validates it against the typed intent
// before any process runs.
type IAMMutationAuthorization struct {
	PlanDocumentSHA256      string
	PlanV1Hash              string
	EnvelopeBindingSHA256   string
	OperationID             string
	StepID                  string
	Attempt                 uint32
	ClaimGeneration         uint64
	ExecutingIdentity       domain.ExecutionIdentity
	ObservationRevision     string
	ObservedAt              time.Time
	ValidUntil              time.Time
	AuthorizationValidUntil time.Time
	Now                     time.Time
	// AppliedRecordRevision is empty for ApplyIdentities. RollbackIdentities
	// requires the exact revision loaded from the trusted durable step result;
	// the record's self-hash alone is not an authenticity boundary.
	AppliedRecordRevision string
}

func (authorization IAMMutationAuthorization) validate(intent bootstrap.StepIntent, kind bootstrap.IntentKind) error {
	authorizationDeadline := authorization.AuthorizationValidUntil
	if authorizationDeadline.IsZero() {
		authorizationDeadline = authorization.ValidUntil
	}
	switch {
	case !iamSHA256Pattern.MatchString(authorization.PlanDocumentSHA256),
		!iamSHA256Pattern.MatchString(authorization.PlanV1Hash),
		!iamSHA256Pattern.MatchString(authorization.EnvelopeBindingSHA256),
		!iamSHA256Pattern.MatchString(authorization.ObservationRevision),
		!iamOperationIDPattern.MatchString(authorization.OperationID),
		authorization.Attempt <= 0, authorization.ClaimGeneration <= 0:
		return iamError(IAMFailureAuthorization, "authorization fields")
	case !authorization.ExecutingIdentity.Valid(), authorization.ExecutingIdentity != domain.IdentityHuman:
		return iamError(IAMFailureAuthorization, "executing identity")
	case !iamValidUTC(authorization.ObservedAt), !iamValidUTC(authorization.ValidUntil), !iamValidUTC(authorization.Now),
		!iamValidUTC(authorizationDeadline),
		!authorization.ObservedAt.Before(authorization.ValidUntil),
		authorization.ValidUntil.Sub(authorization.ObservedAt) > observation.MaxEvidenceLifetime,
		authorization.Now.Before(authorization.ObservedAt), !authorization.Now.Before(authorization.ValidUntil),
		!authorization.Now.Before(authorizationDeadline):
		return iamError(IAMFailureAuthorization, "observation freshness")
	case intent.Kind != kind, intent.StepID != authorization.StepID:
		return iamError(IAMFailureAuthorization, "intent kind")
	case intent.EnvelopeBindingSHA256 != authorization.EnvelopeBindingSHA256, intent.ExecutingIdentity != authorization.ExecutingIdentity:
		return iamError(IAMFailureAuthorization, "intent binding")
	}
	return nil
}

func iamValidUTC(value time.Time) bool {
	if value.IsZero() {
		return false
	}
	_, offset := value.Zone()
	return offset == 0
}

// IAMIdentitiesDesired is the complete T5 desired state. It is derived from
// the catalog and the manifest projection; the adapter validates it again.
type IAMIdentitiesDesired struct {
	Principals             IAMPrincipalSet     `json:"principals"`
	Roles                  []IAMRoleDefinition `json:"roles"`
	ProjectBindings        []IAMBindingSpec    `json:"projectBindings"`
	SubnetBindings         []IAMBindingSpec    `json:"subnetBindings"`
	ServiceAccountBindings []IAMBindingSpec    `json:"serviceAccountBindings"`
	configuration          config.HarnessConfiguration
}

// IAMDesiredIdentities derives the exact T5 desired state.
func IAMDesiredIdentities(configuration config.HarnessConfiguration, humanAccount string) (IAMIdentitiesDesired, error) {
	desired, err := iamDesiredIdentities(configuration, humanAccount)
	if err != nil {
		return IAMIdentitiesDesired{}, err
	}
	desired.configuration = configuration
	return desired, nil
}

func iamDesiredIdentities(configuration config.HarnessConfiguration, humanAccount string) (IAMIdentitiesDesired, error) {
	principals, err := IAMHarnessPrincipals(configuration, humanAccount)
	if err != nil {
		return IAMIdentitiesDesired{}, err
	}
	projectBindings, err := IAMProjectBindings(principals, configuration)
	if err != nil {
		return IAMIdentitiesDesired{}, err
	}
	serviceAccountBindings, err := IAMServiceAccountBindings(principals, configuration)
	if err != nil {
		return IAMIdentitiesDesired{}, err
	}
	subnetBindings, err := IAMSubnetworkBindings(principals, configuration)
	if err != nil {
		return IAMIdentitiesDesired{}, err
	}
	return IAMIdentitiesDesired{
		Principals:      principals,
		Roles:           iamHarnessRoles(configuration),
		ProjectBindings: projectBindings, SubnetBindings: subnetBindings, ServiceAccountBindings: serviceAccountBindings,
	}, nil
}

func (desired IAMIdentitiesDesired) validate() error {
	principals := desired.Principals
	if desired.configuration.Project() == "" {
		return iamError(IAMFailureInvalid, "desired state provenance")
	}
	expected, err := iamDesiredIdentities(desired.configuration, principals.Human.Email)
	if err != nil || !iamEqualDesiredIdentities(desired, expected) {
		return iamError(IAMFailureInvalid, "desired state provenance")
	}
	if !iamProjectIDPattern.MatchString(principals.Project) || !iamValidMember(principals.Human.Member) ||
		principals.Human.Role != IAMPrincipalHuman || principals.CI.Role != IAMPrincipalCI || !iamValidMember(principals.CI.Member) {
		return iamError(IAMFailureInvalid, "principals")
	}
	seen := make(map[string]struct{}, 4)
	for _, account := range principals.ServiceAccounts() {
		if !iamServiceAccountEmailPattern.MatchString(account.Email) || account.Member != "serviceAccount:"+account.Email ||
			!iamServiceAccountBelongsToProject(account.Email, principals.Project) {
			return iamError(IAMFailureInvalid, "service accounts")
		}
		if _, duplicate := seen[account.Email]; duplicate {
			return iamError(IAMFailureInvalid, "service accounts")
		}
		seen[account.Email] = struct{}{}
	}
	if len(desired.Roles) != 5 {
		return iamError(IAMFailureInvalid, "roles")
	}
	roles := make(map[string]struct{}, 5)
	for _, definition := range desired.Roles {
		if err := ValidateIAMRoleDefinition(definition); err != nil || !iamTestRoleID(definition.ID) {
			return iamError(IAMFailureInvalid, "roles")
		}
		roles[IAMCustomRoleName(principals.Project, definition.ID)] = struct{}{}
	}
	if len(roles) != 5 {
		return iamError(IAMFailureInvalid, "roles")
	}
	return desired.validateBindings(roles, seen)
}

func iamEqualDesiredIdentities(first, second IAMIdentitiesDesired) bool {
	if first.Principals != second.Principals || len(first.Roles) != len(second.Roles) {
		return false
	}
	for index := range first.Roles {
		if !iamEqualRoleDefinition(first.Roles[index], second.Roles[index]) {
			return false
		}
	}
	firstProject, firstProjectErr := IAMBindingFingerprint(first.ProjectBindings)
	secondProject, secondProjectErr := IAMBindingFingerprint(second.ProjectBindings)
	firstAccounts, firstAccountsErr := IAMBindingFingerprint(first.ServiceAccountBindings)
	secondAccounts, secondAccountsErr := IAMBindingFingerprint(second.ServiceAccountBindings)
	firstSubnet, firstSubnetErr := IAMBindingFingerprint(first.SubnetBindings)
	secondSubnet, secondSubnetErr := IAMBindingFingerprint(second.SubnetBindings)
	return firstProjectErr == nil && secondProjectErr == nil && firstAccountsErr == nil && secondAccountsErr == nil &&
		firstSubnetErr == nil && secondSubnetErr == nil && firstProject == secondProject &&
		firstAccounts == secondAccounts && firstSubnet == secondSubnet
}

func (desired IAMIdentitiesDesired) validateBindings(roles map[string]struct{}, accounts map[string]struct{}) error {
	principals := desired.Principals
	members := map[string]struct{}{principals.Human.Member: {}, principals.CI.Member: {}}
	for _, account := range principals.ServiceAccounts() {
		members[account.Member] = struct{}{}
	}
	if err := iamValidateBindingSpecs(desired.ProjectBindings); err != nil {
		return iamError(IAMFailureInvalid, "project bindings")
	}
	for _, spec := range desired.ProjectBindings {
		_, catalogRole := roles[spec.Role]
		_, knownMember := members[spec.Member]
		conditionedMutation := spec.Condition != nil && (spec.Role == IAMCustomRoleName(principals.Project, desired.configuration.Names().OperatorRole) ||
			spec.Role == IAMCustomRoleName(principals.Project, desired.configuration.Names().DestructiveRole))
		unconditionedSupport := spec.Condition == nil && ((spec.Member == principals.TestOperator.Member &&
			spec.Role == IAMCustomRoleName(principals.Project, desired.configuration.Names().OperatorSupportRole)) ||
			((spec.Member == principals.TestDestructive.Member || spec.Member == principals.TestWipe.Member) &&
				spec.Role == IAMCustomRoleName(principals.Project, desired.configuration.Names().DestructiveSupportRole)))
		if spec.Target != IAMBindingTargetProject || spec.Project != principals.Project || !catalogRole || !knownMember ||
			(!conditionedMutation && !unconditionedSupport) || spec.Member == principals.Human.Member || spec.Member == principals.CI.Member {
			return iamError(IAMFailureInvalid, "project bindings")
		}
	}
	if err := iamValidateBindingSpecs(desired.SubnetBindings); err != nil {
		return iamError(IAMFailureInvalid, "subnetwork bindings")
	}
	for _, spec := range desired.SubnetBindings {
		if spec.Target != IAMBindingTargetSubnetwork || spec.Project != principals.Project ||
			spec.Resource != desired.configuration.Subnet() || spec.Location != desired.configuration.Region() ||
			spec.Role != IAMCustomRoleName(principals.Project, desired.configuration.Names().SubnetUserRole) ||
			spec.Member != principals.TestOperator.Member || spec.Condition != nil {
			return iamError(IAMFailureInvalid, "subnetwork bindings")
		}
	}
	if err := iamValidateBindingSpecs(desired.ServiceAccountBindings); err != nil {
		return iamError(IAMFailureInvalid, "service-account bindings")
	}
	for _, spec := range desired.ServiceAccountBindings {
		_, knownAccount := accounts[spec.Resource]
		_, knownMember := members[spec.Member]
		if spec.Target != IAMBindingTargetServiceAccount || spec.Project != principals.Project || !knownAccount || !knownMember ||
			(spec.Role != IAMTokenCreatorRole && spec.Role != IAMServiceAccountUserRole) || spec.Condition != nil {
			return iamError(IAMFailureInvalid, "service-account bindings")
		}
	}
	return nil
}

func iamTestRoleID(roleID string) bool {
	_, ok := iamBaseTestRoleID(roleID)
	return ok
}

func iamServiceAccountBelongsToProject(email, project string) bool {
	return len(email) > len(project)+len("@.iam.gserviceaccount.com") &&
		email[len(email)-len(project)-len(".iam.gserviceaccount.com")-1:] == "@"+project+".iam.gserviceaccount.com"
}

// IAMRoleRevision records one role this operation changed so rollback can
// restore exactly the prior observed definition.
type IAMRoleRevision struct {
	ID    string             `json:"id"`
	Prior IAMRoleObservation `json:"prior"`
	After IAMRoleObservation `json:"after"`
}

// IAMIdentitiesRecord is the durable, non-secret result of ApplyIdentities.
// Created and Added fields list only what this operation changed.
type IAMIdentitiesRecord struct {
	PlanDocumentSHA256     string                         `json:"planDocumentSha256"`
	PlanV1Hash             string                         `json:"planV1Hash"`
	EnvelopeBindingSHA256  string                         `json:"envelopeBindingSha256"`
	OperationID            string                         `json:"operationId"`
	StepID                 string                         `json:"stepId"`
	Attempt                uint32                         `json:"attempt"`
	ClaimGeneration        uint64                         `json:"claimGeneration"`
	Project                string                         `json:"project"`
	ServiceAccounts        []IAMServiceAccountObservation `json:"serviceAccounts"`
	CreatedServiceAccounts []string                       `json:"createdServiceAccounts"`
	UserManagedKeys        int                            `json:"userManagedKeys"`
	Roles                  []IAMRoleObservation           `json:"roles"`
	CreatedRoles           []string                       `json:"createdRoles"`
	UpdatedRoles           []IAMRoleRevision              `json:"updatedRoles"`
	AddedBindings          []IAMBindingSpec               `json:"addedBindings"`
	RoleFingerprint        string                         `json:"roleFingerprint"`
	BindingFingerprint     string                         `json:"bindingFingerprint"`
	ObservedAt             time.Time                      `json:"observedAt"`
	Revision               string                         `json:"revision"`
}

// ApplyIdentities performs T5: describe-before-create of the four service
// accounts, exact create/update of the five catalog roles, and etag-safe
// read-modify-write of the project, subnetwork, and service-account policies. It fails
// closed before any process runs when the authorization, intent, or desired
// state is not exactly admissible.
func (client *IAMClient) ApplyIdentities(ctx context.Context, authorization IAMMutationAuthorization, intent bootstrap.StepIntent, desired IAMIdentitiesDesired) (IAMIdentitiesRecord, error) {
	if client == nil || ctx == nil {
		return IAMIdentitiesRecord{}, iamError(IAMFailureInvalid, "client")
	}
	if err := authorization.validate(intent, bootstrap.IntentIdentities); err != nil {
		return IAMIdentitiesRecord{}, err
	}
	if authorization.AppliedRecordRevision != "" {
		return IAMIdentitiesRecord{}, iamError(IAMFailureAuthorization, "apply record revision")
	}
	if err := desired.validate(); err != nil {
		return IAMIdentitiesRecord{}, err
	}
	authorize := client.authorizationGate(authorization, intent)
	if err := authorize(); err != nil {
		return IAMIdentitiesRecord{}, err
	}
	record := IAMIdentitiesRecord{
		PlanDocumentSHA256: authorization.PlanDocumentSHA256, PlanV1Hash: authorization.PlanV1Hash,
		EnvelopeBindingSHA256: authorization.EnvelopeBindingSHA256,
		OperationID:           authorization.OperationID, StepID: authorization.StepID, Attempt: authorization.Attempt,
		ClaimGeneration: authorization.ClaimGeneration, Project: desired.Principals.Project, ObservedAt: authorization.Now,
		CreatedServiceAccounts: []string{}, CreatedRoles: []string{}, UpdatedRoles: []IAMRoleRevision{}, AddedBindings: []IAMBindingSpec{},
	}
	command := commandContext{account: desired.Principals.Human.Email, project: desired.Principals.Project}
	if err := client.applyServiceAccounts(ctx, command, desired, &record, authorize); err != nil {
		return client.finishRecord(desired, record, err)
	}
	if err := client.applyRoles(ctx, command, desired, &record, authorize); err != nil {
		return client.finishRecord(desired, record, err)
	}
	documentPrefix := authorization.OperationID + "-" + authorization.StepID + "-" + iamAttemptSuffix(uint64(authorization.Attempt))
	added, err := client.applyPolicy(ctx, command, client.projectPolicyReader(command), func(path string) iamCommand {
		return iamProjectPolicySetArguments(command, path)
	}, documentPrefix+"-project", desired.ProjectBindings, authorize)
	if err != nil {
		return client.finishRecord(desired, record, err)
	}
	record.AddedBindings = append(record.AddedBindings, added...)
	added, err = client.applyPolicy(ctx, command,
		client.subnetPolicyReader(command, desired.configuration.Subnet(), desired.configuration.Region()),
		func(path string) iamCommand {
			return iamSubnetworkPolicySetArguments(command, desired.configuration.Subnet(), desired.configuration.Region(), path)
		}, documentPrefix+"-subnetwork", desired.SubnetBindings, authorize)
	if err != nil {
		return client.finishRecord(desired, record, err)
	}
	record.AddedBindings = append(record.AddedBindings, added...)
	for _, account := range desired.Principals.ServiceAccounts() {
		specs := iamBindingsForResource(desired.ServiceAccountBindings, account.Email)
		if len(specs) == 0 {
			continue
		}
		email := account.Email
		added, err := client.applyPolicy(ctx, command, client.serviceAccountPolicyReader(command, email), func(path string) iamCommand {
			return iamServiceAccountPolicySetArguments(command, email, path)
		}, documentPrefix+"-"+iamDocumentToken(email), specs, authorize)
		if err != nil {
			return client.finishRecord(desired, record, err)
		}
		record.AddedBindings = append(record.AddedBindings, added...)
	}
	return client.finishRecord(desired, record, nil)
}

func (client *IAMClient) finishRecord(desired IAMIdentitiesDesired, record IAMIdentitiesRecord, operationErr error) (IAMIdentitiesRecord, error) {
	roleFingerprint, err := IAMRoleFingerprint(desired.Roles)
	if err != nil {
		return IAMIdentitiesRecord{}, iamError(IAMFailureInvalid, "roles")
	}
	bindingFingerprint, err := IAMBindingFingerprint(iamAllDesiredBindings(desired))
	if err != nil {
		return IAMIdentitiesRecord{}, iamError(IAMFailureInvalid, "bindings")
	}
	record.RoleFingerprint, record.BindingFingerprint = roleFingerprint, bindingFingerprint
	record.Revision = ""
	revision, revisionErr := iamHashCanonical(record)
	if revisionErr != nil {
		return IAMIdentitiesRecord{}, iamError(IAMFailureInvalid, "record revision")
	}
	record.Revision = revision
	return record, operationErr
}

func (client *IAMClient) authorizationGate(authorization IAMMutationAuthorization, intent bootstrap.StepIntent) func() error {
	previous := authorization.Now
	return func() error {
		now := client.clock()
		if !iamValidUTC(now) || now.Before(previous) {
			return iamError(IAMFailureAuthorization, "client clock")
		}
		authorization.Now = now
		if err := authorization.validate(intent, bootstrap.IntentIdentities); err != nil {
			return err
		}
		previous = now
		return nil
	}
}

func (client *IAMClient) applyServiceAccounts(ctx context.Context, command commandContext, desired IAMIdentitiesDesired, record *IAMIdentitiesRecord, authorize func() error) error {
	existing, err := client.listServiceAccounts(ctx, command)
	if err != nil {
		return err
	}
	// Observe every preexisting account before any create so a key or
	// disabled state on one account blocks the whole step without mutation.
	for _, account := range desired.Principals.ServiceAccounts() {
		if _, present := existing[account.Email]; present {
			observed, verifyErr := client.verifyServiceAccount(ctx, command, account.Email)
			if verifyErr != nil {
				return verifyErr
			}
			if observed.UniqueID != existing[account.Email] {
				return iamError(IAMFailureDrift, "existing service account replaced during discovery")
			}
		}
	}
	for _, account := range desired.Principals.ServiceAccounts() {
		if _, present := existing[account.Email]; !present {
			created, createErr := client.createServiceAccount(ctx, command, account, authorize)
			if createErr != nil {
				// A fresh matching observation proves convergence, not ownership:
				// another actor may have won the same-name create race. Preserve
				// the observation, but never authorize rollback deletion from it.
				if observed, observeErr := client.verifyServiceAccount(ctx, command, account.Email); observeErr == nil {
					record.ServiceAccounts = append(record.ServiceAccounts, observed)
				}
				return createErr
			}
			record.CreatedServiceAccounts = append(record.CreatedServiceAccounts, account.Email)
			record.ServiceAccounts = append(record.ServiceAccounts, created)
		}
		observed, verifyErr := client.verifyServiceAccount(ctx, command, account.Email)
		if verifyErr != nil {
			return verifyErr
		}
		if originalID, present := existing[account.Email]; present {
			if observed.UniqueID != originalID {
				return iamError(IAMFailureDrift, "existing service account replaced before verification")
			}
			record.ServiceAccounts = append(record.ServiceAccounts, observed)
		} else {
			// Only the create response proves which incarnation this operation
			// created. A later same-name read must never replace that identity.
			original := record.ServiceAccounts[len(record.ServiceAccounts)-1]
			if observed.UniqueID != original.UniqueID {
				return iamError(IAMFailureDrift, "created service account replaced before verification")
			}
			record.ServiceAccounts[len(record.ServiceAccounts)-1] = observed
		}
	}
	return nil
}

func (client *IAMClient) createServiceAccount(ctx context.Context, command commandContext, account IAMPrincipal, authorize func() error) (IAMServiceAccountObservation, error) {
	accountID, ok := iamServiceAccountID(account.Email)
	if !ok {
		return IAMServiceAccountObservation{}, iamError(IAMFailureInvalid, "service accounts")
	}
	if err := authorize(); err != nil {
		return IAMServiceAccountObservation{}, err
	}
	output, runErr := client.run(ctx, iamServiceAccountCreateArguments(command, accountID, "CtrlDB "+string(account.Role),
		"CtrlDB WF-TEST-01 "+string(account.Role)+" ("+IAMCatalogVersion+")"), false)
	if runErr != nil {
		return IAMServiceAccountObservation{}, runErr
	}
	observed, parseErr := iamParseServiceAccount(output, command.project, account.Email)
	if parseErr != nil {
		return IAMServiceAccountObservation{}, iamError(IAMFailureSchema, iamSchemaServiceAccountCreate)
	}
	return observed, nil
}

// verifyServiceAccount proves the exact account exists in the project, is
// enabled, and has no user-managed key.
func (client *IAMClient) verifyServiceAccount(ctx context.Context, command commandContext, email string) (IAMServiceAccountObservation, error) {
	output, runErr := client.readAccountDocument(ctx, command, email)
	if runErr != nil {
		return IAMServiceAccountObservation{}, runErr
	}
	observed, parseErr := iamParseServiceAccount(output, command.project, email)
	if parseErr != nil {
		return IAMServiceAccountObservation{}, iamError(IAMFailureSchema, iamSchemaServiceAccountDescribe)
	}
	if observed.Disabled {
		return IAMServiceAccountObservation{}, iamError(IAMFailureDrift, "service account disabled")
	}
	keysOutput, runErr := client.readAccountKeysDocument(ctx, command, email)
	if runErr != nil {
		return IAMServiceAccountObservation{}, runErr
	}
	keys, parseErr := iamParseUserManagedKeyCount(keysOutput)
	if parseErr != nil {
		return IAMServiceAccountObservation{}, iamError(IAMFailureSchema, iamSchemaServiceAccountKeys)
	}
	if keys != 0 {
		return IAMServiceAccountObservation{}, iamError(IAMFailureVerification, "service account has user-managed keys")
	}
	return observed, nil
}

type iamServiceAccountListWire struct {
	Email     string `json:"email"`
	ProjectID string `json:"projectId"`
	UniqueID  string `json:"uniqueId"`
}

func (client *IAMClient) listServiceAccounts(ctx context.Context, command commandContext) (map[string]string, error) {
	output, err := client.readAccountList(ctx, command)
	if err != nil {
		return nil, err
	}
	var wire []iamServiceAccountListWire
	if err := decodeNetworkProviderJSON(output, &wire); err != nil {
		return nil, iamError(IAMFailureSchema, schemaServiceAccounts)
	}
	result := make(map[string]string, len(wire))
	seenIDs := make(map[string]bool, len(wire))
	for _, item := range wire {
		if item.ProjectID != command.project || !iamUniqueIDPattern.MatchString(item.UniqueID) || item.Email == "" {
			return nil, iamError(IAMFailureSchema, schemaServiceAccounts)
		}
		if _, duplicate := result[item.Email]; duplicate || seenIDs[item.UniqueID] {
			return nil, iamError(IAMFailureSchema, schemaServiceAccounts)
		}
		result[item.Email] = item.UniqueID
		seenIDs[item.UniqueID] = true
	}
	return result, nil
}

type iamRoleListWire struct {
	Name    string `json:"name"`
	Deleted bool   `json:"deleted"`
}

func (client *IAMClient) listRoles(ctx context.Context, command commandContext) (map[string]bool, error) {
	output, err := client.readRoleList(ctx, command)
	if err != nil {
		return nil, err
	}
	var wire []iamRoleListWire
	if err := decodeNetworkProviderJSON(output, &wire); err != nil {
		return nil, iamError(IAMFailureSchema, schemaRoles)
	}
	result := make(map[string]bool, len(wire))
	for _, item := range wire {
		if !iamRoleNamePattern.MatchString(item.Name) {
			return nil, iamError(IAMFailureSchema, schemaRoles)
		}
		if _, duplicate := result[item.Name]; duplicate {
			return nil, iamError(IAMFailureSchema, schemaRoles)
		}
		result[item.Name] = item.Deleted
	}
	return result, nil
}

func (client *IAMClient) applyRoles(ctx context.Context, command commandContext, desired IAMIdentitiesDesired, record *IAMIdentitiesRecord, authorize func() error) error {
	existing, err := client.listRoles(ctx, command)
	if err != nil {
		return err
	}
	// Observe every role before any mutation so a deleted reserved ID blocks
	// the whole step without creating or updating anything.
	priors := make(map[string]*IAMRoleObservation, len(desired.Roles))
	for _, definition := range desired.Roles {
		deleted, present := existing[IAMCustomRoleName(command.project, definition.ID)]
		if deleted {
			return iamError(IAMFailureDrift, "deleted role with the reserved ID exists")
		}
		if present {
			observed, describeErr := client.describeRole(ctx, command, definition.ID)
			if describeErr != nil {
				return describeErr
			}
			priors[definition.ID] = &observed
		}
	}
	documentPrefix := record.OperationID + "-" + record.StepID + "-" + iamAttemptSuffix(uint64(record.Attempt))
	for _, definition := range desired.Roles {
		prior := priors[definition.ID]
		if prior != nil && iamRoleMatches(*prior, definition) {
			record.Roles = append(record.Roles, *prior)
			continue
		}
		etag, render := "", iamRoleCreateArguments
		if prior != nil {
			etag, render = prior.Etag, iamRoleUpdateArguments
		}
		mutated, mutateErr := client.mutateRole(ctx, command, definition, etag, documentPrefix+"-"+definition.ID, render, authorize)
		if mutateErr != nil {
			// As with service-account creates, a matching read after an
			// ambiguous provider error does not prove this operation owns the
			// mutation. Record only the observation and fail closed.
			if observed, observeErr := client.describeRole(ctx, command, definition.ID); observeErr == nil && iamRoleMatches(observed, definition) {
				record.Roles = append(record.Roles, observed)
			}
			return mutateErr
		}
		// Preserve the authoritative mutation response before verification. A
		// later matching definition with a different etag is somebody else's
		// revision, never evidence that this operation owns that revision.
		record.Roles = append(record.Roles, mutated)
		if prior != nil {
			record.UpdatedRoles = append(record.UpdatedRoles, IAMRoleRevision{ID: definition.ID, Prior: *prior, After: mutated})
		} else {
			record.CreatedRoles = append(record.CreatedRoles, definition.ID)
		}
		if !iamRoleMatches(mutated, definition) {
			return iamError(IAMFailureVerification, "role mutation response does not match its definition")
		}
		observed, describeErr := client.describeRole(ctx, command, definition.ID)
		if describeErr != nil {
			return describeErr
		}
		if !iamEqualRoleObservation(observed, mutated) {
			return iamError(IAMFailureDrift, "role revision changed after mutation")
		}
	}
	return nil
}

func (client *IAMClient) describeRole(ctx context.Context, command commandContext, roleID string) (IAMRoleObservation, error) {
	output, err := client.readRoleDocument(ctx, command, roleID)
	if err != nil {
		return IAMRoleObservation{}, err
	}
	observed, parseErr := iamParseRole(output, command.project, roleID)
	if parseErr != nil {
		return IAMRoleObservation{}, iamError(IAMFailureSchema, iamSchemaRoleDescribe)
	}
	return observed, nil
}

func (client *IAMClient) mutateRole(ctx context.Context, command commandContext, definition IAMRoleDefinition, etag, documentName string, render func(commandContext, string, string) iamCommand, authorize func() error) (IAMRoleObservation, error) {
	document, err := iamRenderRoleDocument(definition, etag)
	if err != nil {
		return IAMRoleObservation{}, iamError(IAMFailureInvalid, "role document")
	}
	path, cleanup, err := client.writeDocument(documentName, document)
	if err != nil {
		return IAMRoleObservation{}, err
	}
	defer cleanup()
	rendered := render(command, definition.ID, path)
	if rendered.write != nil {
		rendered.write.document = document
	}
	if err := authorize(); err != nil {
		return IAMRoleObservation{}, err
	}
	output, runErr := client.run(ctx, rendered, false)
	if runErr != nil {
		return IAMRoleObservation{}, runErr
	}
	observed, parseErr := iamParseRole(output, command.project, definition.ID)
	if parseErr != nil {
		return IAMRoleObservation{}, iamError(IAMFailureSchema, rendered.schema)
	}
	return observed, nil
}

// applyPolicy converges one policy on the desired bindings with bounded
// etag-conflict retries. It returns the bindings that were absent before
// this operation added them. A set failure whose re-read shows an unchanged
// etag is terminal; only an observed etag change is retried.
func (client *IAMClient) applyPolicy(ctx context.Context, command commandContext, get iamPolicyRead, set func(string) iamCommand, documentName string, specs []IAMBindingSpec, authorize func() error) ([]IAMBindingSpec, error) {
	for attempt := 1; attempt <= iamEtagAttempts; attempt++ {
		current, err := get(ctx)
		if err != nil {
			return nil, err
		}
		merged, added := iamPolicyWithBindings(current, specs)
		if len(added) == 0 {
			return []IAMBindingSpec{}, nil
		}
		result, err := client.setPolicy(ctx, command, get, set, documentName+"-"+iamAttemptSuffix(uint64(attempt)), merged, current.Etag, authorize)
		if err != nil {
			var failure *IAMError
			if errors.As(err, &failure) && failure.kind == IAMFailureConflict {
				continue
			}
			return nil, err
		}
		if !iamEqualPolicyBindings(result, merged) {
			return nil, iamError(IAMFailureVerification, "policy does not equal the rendered policy after set")
		}
		return added, nil
	}
	return nil, iamError(IAMFailureConflict, "etag retries exhausted")
}

func (client *IAMClient) readPolicy(ctx context.Context, get iamCommand) (iamPolicy, error) {
	output, err := client.run(ctx, get, true)
	if err != nil {
		return iamPolicy{}, err
	}
	policy, parseErr := iamParsePolicy(output)
	if parseErr != nil {
		return iamPolicy{}, iamError(IAMFailureSchema, get.schema)
	}
	return policy, nil
}

func (client *IAMClient) setPolicy(ctx context.Context, command commandContext, get iamPolicyRead, set func(string) iamCommand, documentName string, policy iamPolicy, sentEtag string, authorize func() error) (iamPolicy, error) {
	document, err := iamRenderPolicyDocument(policy)
	if err != nil {
		return iamPolicy{}, iamError(IAMFailureInvalid, "policy document")
	}
	path, cleanup, err := client.writeDocument(documentName, document)
	if err != nil {
		return iamPolicy{}, err
	}
	defer cleanup()
	rendered := set(path)
	if rendered.write != nil {
		rendered.write.document = document
	}
	if err := authorize(); err != nil {
		return iamPolicy{}, err
	}
	output, runErr := client.run(ctx, rendered, false)
	if runErr != nil {
		observed, readErr := get(ctx)
		if readErr == nil && iamEqualPolicyBindings(observed, policy) {
			return iamPolicy{}, iamError(IAMFailureVerification, "ambiguous policy mutation ownership")
		}
		if readErr == nil && observed.Etag != sentEtag {
			return iamPolicy{}, iamError(IAMFailureConflict, rendered.schema)
		}
		return iamPolicy{}, runErr
	}
	result, parseErr := iamParsePolicy(output)
	if parseErr != nil {
		observed, readErr := get(ctx)
		if readErr == nil && iamEqualPolicyBindings(observed, policy) {
			return observed, nil
		}
		return iamPolicy{}, iamError(IAMFailureSchema, rendered.schema)
	}
	observed, readErr := get(ctx)
	if readErr != nil {
		return iamPolicy{}, readErr
	}
	if !iamEqualPolicyBindings(result, observed) || result.Etag != observed.Etag {
		return iamPolicy{}, iamError(IAMFailureVerification, rendered.schema)
	}
	_ = command
	return observed, nil
}

// IAMRollbackRecord lists exactly what a rollback removed or restored.
type IAMRollbackRecord struct {
	OperationID            string            `json:"operationId"`
	StepID                 string            `json:"stepId"`
	RemovedBindings        []IAMBindingSpec  `json:"removedBindings"`
	RestoredRoles          []string          `json:"restoredRoles"`
	DeletedRoles           []string          `json:"deletedRoles"`
	DeletedServiceAccounts []string          `json:"deletedServiceAccounts"`
	Untouched              []IAMRoleRevision `json:"untouched"`
}

// RollbackIdentities removes only the bindings, roles, and service accounts
// the recorded ApplyIdentities operation created and restores the prior
// definition of any role it updated. Preexisting resources are never touched.
func (client *IAMClient) RollbackIdentities(ctx context.Context, authorization IAMMutationAuthorization, intent bootstrap.StepIntent, desired IAMIdentitiesDesired, record IAMIdentitiesRecord) (IAMRollbackRecord, error) {
	if client == nil || ctx == nil {
		return IAMRollbackRecord{}, iamError(IAMFailureInvalid, "client")
	}
	if err := authorization.validate(intent, bootstrap.IntentIdentities); err != nil {
		return IAMRollbackRecord{}, err
	}
	if err := desired.validate(); err != nil {
		return IAMRollbackRecord{}, err
	}
	authorize := client.authorizationGate(authorization, intent)
	if err := authorize(); err != nil {
		return IAMRollbackRecord{}, err
	}
	if err := iamValidateRollbackRecord(desired, authorization, record); err != nil {
		return IAMRollbackRecord{}, err
	}
	if len(record.CreatedRoles) > 0 {
		if preparer, ok := client.runner.(interface{ prepareRoleDeletion(context.Context) error }); ok {
			if err := preparer.prepareRoleDeletion(ctx); err != nil {
				return IAMRollbackRecord{}, iamError(IAMFailureProcess, "role deletion runtime")
			}
			if err := authorize(); err != nil {
				return IAMRollbackRecord{}, err
			}
		}
	}
	command := commandContext{account: desired.Principals.Human.Email, project: desired.Principals.Project}
	result := IAMRollbackRecord{OperationID: record.OperationID, StepID: record.StepID, RemovedBindings: []IAMBindingSpec{},
		RestoredRoles: []string{}, DeletedRoles: []string{}, DeletedServiceAccounts: []string{}, Untouched: []IAMRoleRevision{}}
	if err := client.preflightRollbackResources(ctx, command, record); err != nil {
		return IAMRollbackRecord{}, err
	}
	documentPrefix := authorization.OperationID + "-" + authorization.StepID + "-rollback-" + iamAttemptSuffix(uint64(authorization.Attempt))
	if err := client.rollbackBindings(ctx, command, desired, record, documentPrefix, &result, authorize); err != nil {
		return result, err
	}
	for _, revision := range record.UpdatedRoles {
		prior := IAMRoleDefinition{ID: revision.ID, Title: revision.Prior.Title, Description: revision.Prior.Description,
			Stage: revision.Prior.Stage, Permissions: append([]string(nil), revision.Prior.Permissions...)}
		sort.Strings(prior.Permissions)
		if err := client.restoreRole(ctx, command, revision, prior, documentPrefix+"-"+revision.ID, authorize); err != nil {
			return result, err
		}
		result.RestoredRoles = append(result.RestoredRoles, revision.ID)
	}
	for _, roleID := range record.CreatedRoles {
		expected, ok := iamRecordedRole(record.Roles, roleID)
		if !ok {
			return result, iamError(IAMFailureAuthorization, "created role observation")
		}
		current, err := client.describeRole(ctx, command, roleID)
		if err != nil || !iamEqualRoleObservation(current, expected) {
			return result, iamError(IAMFailureDrift, "created role changed before rollback")
		}
		if err := authorize(); err != nil {
			return result, err
		}
		output, err := client.run(ctx, iamRoleDeleteArguments(command, roleID, expected.Etag), false)
		if err != nil {
			return result, err
		}
		deleted, err := iamParseRole(output, command.project, roleID)
		if err != nil || !deleted.Deleted || deleted.Etag == expected.Etag {
			return result, iamError(IAMFailureVerification, "conditional role deletion response")
		}
		comparable := deleted
		comparable.Deleted = false
		comparable.Etag = expected.Etag
		if !iamEqualRoleObservation(comparable, expected) {
			return result, iamError(IAMFailureVerification, "deleted role identity")
		}
		observed, err := client.describeRole(ctx, command, roleID)
		if err != nil || !iamEqualRoleObservation(observed, deleted) {
			return result, iamError(IAMFailureVerification, "deleted role readback")
		}

		roles, err := client.listRoles(ctx, command)
		if err != nil || !roles[IAMCustomRoleName(command.project, roleID)] {
			return result, iamError(IAMFailureVerification, "created role deletion")
		}
		result.DeletedRoles = append(result.DeletedRoles, roleID)
	}
	for _, email := range record.CreatedServiceAccounts {
		expected, ok := iamRecordedServiceAccount(record.ServiceAccounts, email)
		if !ok {
			return result, iamError(IAMFailureAuthorization, "created service-account observation")
		}
		current, err := client.verifyServiceAccount(ctx, command, email)
		if err != nil || current != expected {
			return result, iamError(IAMFailureDrift, "created service account changed before rollback")
		}
		if err := authorize(); err != nil {
			return result, err
		}
		deletion, err := iamServiceAccountDeleteArguments(command, expected.UniqueID)
		if err != nil {
			return result, iamError(IAMFailureAuthorization, "service-account deletion identity")
		}
		if _, err := client.run(ctx, deletion, false); err != nil {
			return result, err
		}
		if err := client.verifyServiceAccountDeletion(ctx, command, expected.UniqueID); err != nil {
			return result, err
		}
		result.DeletedServiceAccounts = append(result.DeletedServiceAccounts, email)
	}
	return result, nil
}

func (client *IAMClient) preflightRollbackResources(ctx context.Context, command commandContext, record IAMIdentitiesRecord) error {
	for _, revision := range record.UpdatedRoles {
		current, err := client.describeRole(ctx, command, revision.ID)
		if err != nil || !iamEqualRoleObservation(current, revision.After) {
			return iamError(IAMFailureDrift, "updated role changed before rollback")
		}
	}
	for _, roleID := range record.CreatedRoles {
		expected, ok := iamRecordedRole(record.Roles, roleID)
		if !ok {
			return iamError(IAMFailureAuthorization, "created role observation")
		}
		current, err := client.describeRole(ctx, command, roleID)
		if err != nil || !iamEqualRoleObservation(current, expected) {
			return iamError(IAMFailureDrift, "created role changed before rollback")
		}
	}
	for _, email := range record.CreatedServiceAccounts {
		expected, ok := iamRecordedServiceAccount(record.ServiceAccounts, email)
		if !ok {
			return iamError(IAMFailureAuthorization, "created service-account observation")
		}
		current, err := client.verifyServiceAccount(ctx, command, email)
		if err != nil || current != expected {
			return iamError(IAMFailureDrift, "created service account changed before rollback")
		}
	}
	return nil
}

func iamValidateRollbackRecord(desired IAMIdentitiesDesired, authorization IAMMutationAuthorization, record IAMIdentitiesRecord) error {
	if record.OperationID != authorization.OperationID || record.StepID != authorization.StepID || record.Project != desired.Principals.Project ||
		record.PlanDocumentSHA256 != authorization.PlanDocumentSHA256 || record.PlanV1Hash != authorization.PlanV1Hash ||
		record.EnvelopeBindingSHA256 != authorization.EnvelopeBindingSHA256 ||
		record.Attempt == 0 || record.UserManagedKeys != 0 || !iamValidUTC(record.ObservedAt) || !iamSHA256Pattern.MatchString(record.Revision) {
		return iamError(IAMFailureAuthorization, "record binding")
	}
	if !iamSHA256Pattern.MatchString(authorization.AppliedRecordRevision) || authorization.AppliedRecordRevision != record.Revision {
		return iamError(IAMFailureAuthorization, "trusted record revision")
	}
	canonical := record
	canonical.Revision = ""
	revision, err := iamHashCanonical(canonical)
	if err != nil || revision != record.Revision {
		return iamError(IAMFailureAuthorization, "record revision")
	}
	wantRoles, err := IAMRoleFingerprint(desired.Roles)
	if err != nil || record.RoleFingerprint != wantRoles {
		return iamError(IAMFailureAuthorization, "record role fingerprint")
	}
	wantBindings, err := IAMBindingFingerprint(iamAllDesiredBindings(desired))
	if err != nil || record.BindingFingerprint != wantBindings {
		return iamError(IAMFailureAuthorization, "record binding fingerprint")
	}
	accounts := make(map[string]struct{}, 4)
	for _, account := range desired.Principals.ServiceAccounts() {
		accounts[account.Email] = struct{}{}
	}
	createdAccounts := make(map[string]struct{}, len(record.CreatedServiceAccounts))
	for _, email := range record.CreatedServiceAccounts {
		if _, ok := accounts[email]; !ok {
			return iamError(IAMFailureAuthorization, "record names a service account outside the desired set")
		}
		if _, duplicate := createdAccounts[email]; duplicate {
			return iamError(IAMFailureAuthorization, "record duplicates a created service account")
		}
		createdAccounts[email] = struct{}{}
	}
	createdRoles := make(map[string]struct{}, len(record.CreatedRoles))
	for _, roleID := range record.CreatedRoles {
		if !iamTestRoleID(roleID) {
			return iamError(IAMFailureAuthorization, "record names a role outside the catalog")
		}
		if _, duplicate := createdRoles[roleID]; duplicate {
			return iamError(IAMFailureAuthorization, "record duplicates a created role")
		}
		createdRoles[roleID] = struct{}{}
	}
	updatedRoles := make(map[string]struct{}, len(record.UpdatedRoles))
	for _, revision := range record.UpdatedRoles {
		definition, found := iamDesiredRole(desired.Roles, revision.ID)
		if !found || !iamValidRoleObservation(revision.Prior, record.Project, revision.ID) ||
			!iamValidRoleObservation(revision.After, record.Project, revision.ID) || !iamRoleMatches(revision.After, definition) {
			return iamError(IAMFailureAuthorization, "record names a role outside the catalog")
		}
		if _, created := createdRoles[revision.ID]; created {
			return iamError(IAMFailureAuthorization, "record both created and updated a role")
		}
		if _, duplicate := updatedRoles[revision.ID]; duplicate {
			return iamError(IAMFailureAuthorization, "record duplicates an updated role")
		}
		updatedRoles[revision.ID] = struct{}{}
	}
	all := iamAllDesiredBindings(desired)
	seenBindings := make(map[string]struct{}, len(record.AddedBindings))
	for _, added := range record.AddedBindings {
		key := iamBindingKey(added) + "\x00" + iamConditionKey(added.Condition)
		if _, duplicate := seenBindings[key]; duplicate {
			return iamError(IAMFailureAuthorization, "record duplicates an added binding")
		}
		seenBindings[key] = struct{}{}
		found := false
		for _, spec := range all {
			if iamBindingKey(spec) == iamBindingKey(added) && iamConditionKey(spec.Condition) == iamConditionKey(added.Condition) {
				found = true
			}
		}
		if !found {
			return iamError(IAMFailureAuthorization, "record names a binding outside the desired set")
		}
	}
	if err := iamValidateRecordedObservations(desired, record, createdAccounts, createdRoles, updatedRoles); err != nil {
		return err
	}
	return nil
}

func iamDesiredRole(definitions []IAMRoleDefinition, roleID string) (IAMRoleDefinition, bool) {
	for _, definition := range definitions {
		if definition.ID == roleID {
			return definition, true
		}
	}
	return IAMRoleDefinition{}, false
}

func iamValidRoleObservation(observed IAMRoleObservation, project, roleID string) bool {
	if observed.Name != IAMCustomRoleName(project, roleID) || observed.Deleted || observed.Title == "" || observed.Description == "" ||
		observed.Stage == "" || !iamEtagPattern.MatchString(observed.Etag) || len(observed.Permissions) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(observed.Permissions))
	for _, permission := range observed.Permissions {
		if !iamPermissionPattern.MatchString(permission) {
			return false
		}
		if _, duplicate := seen[permission]; duplicate {
			return false
		}
		seen[permission] = struct{}{}
	}
	return true
}

func iamValidateRecordedObservations(desired IAMIdentitiesDesired, record IAMIdentitiesRecord, createdAccounts, createdRoles, updatedRoles map[string]struct{}) error {
	seenAccounts := make(map[string]struct{}, len(record.ServiceAccounts))
	for _, observed := range record.ServiceAccounts {
		if _, known := iamRecordedPrincipal(desired.Principals.ServiceAccounts(), observed.Email); !known ||
			observed.Name != "projects/"+record.Project+"/serviceAccounts/"+observed.Email || observed.ProjectID != record.Project ||
			!iamUniqueIDPattern.MatchString(observed.UniqueID) || !iamEtagPattern.MatchString(observed.Etag) || observed.Disabled {
			return iamError(IAMFailureAuthorization, "record service-account observation")
		}
		if _, duplicate := seenAccounts[observed.Email]; duplicate {
			return iamError(IAMFailureAuthorization, "record duplicates a service-account observation")
		}
		seenAccounts[observed.Email] = struct{}{}
	}
	for email := range createdAccounts {
		if _, present := seenAccounts[email]; !present {
			return iamError(IAMFailureAuthorization, "created service account lacks an observation")
		}
	}
	seenRoles := make(map[string]struct{}, len(record.Roles))
	for _, observed := range record.Roles {
		roleID := strings.TrimPrefix(observed.Name, "projects/"+record.Project+"/roles/")
		definition, known := iamDesiredRole(desired.Roles, roleID)
		if !known || !iamValidRoleObservation(observed, record.Project, roleID) || !iamRoleMatches(observed, definition) {
			return iamError(IAMFailureAuthorization, "record role observation")
		}
		if _, duplicate := seenRoles[roleID]; duplicate {
			return iamError(IAMFailureAuthorization, "record duplicates a role observation")
		}
		seenRoles[roleID] = struct{}{}
	}
	for roleID := range createdRoles {
		if _, present := seenRoles[roleID]; !present {
			return iamError(IAMFailureAuthorization, "created role lacks an observation")
		}
	}
	for roleID := range updatedRoles {
		if _, present := seenRoles[roleID]; !present {
			return iamError(IAMFailureAuthorization, "updated role lacks an observation")
		}
	}
	return nil
}

func iamRecordedPrincipal(principals []IAMPrincipal, email string) (IAMPrincipal, bool) {
	for _, principal := range principals {
		if principal.Email == email {
			return principal, true
		}
	}
	return IAMPrincipal{}, false
}

func iamRecordedRole(observations []IAMRoleObservation, roleID string) (IAMRoleObservation, bool) {
	for _, observed := range observations {
		if strings.HasSuffix(observed.Name, "/roles/"+roleID) {
			return observed, true
		}
	}
	return IAMRoleObservation{}, false
}

func iamRecordedServiceAccount(observations []IAMServiceAccountObservation, email string) (IAMServiceAccountObservation, bool) {
	for _, observed := range observations {
		if observed.Email == email {
			return observed, true
		}
	}
	return IAMServiceAccountObservation{}, false
}

func iamEqualRoleObservation(first, second IAMRoleObservation) bool {
	return first.Name == second.Name && first.Title == second.Title && first.Description == second.Description &&
		first.Stage == second.Stage && first.Etag == second.Etag && first.Deleted == second.Deleted &&
		equalStrings(first.Permissions, second.Permissions)
}

func iamRoleDefinitionMatchesObservation(definition IAMRoleDefinition, observed IAMRoleObservation) bool {
	if observed.Deleted || observed.Name == "" || observed.Title != definition.Title || observed.Description != definition.Description || observed.Stage != definition.Stage {
		return false
	}
	permissions := append([]string(nil), observed.Permissions...)
	sort.Strings(permissions)
	return equalStrings(permissions, definition.Permissions)
}

func (client *IAMClient) rollbackBindings(ctx context.Context, command commandContext, desired IAMIdentitiesDesired, record IAMIdentitiesRecord, documentPrefix string, result *IAMRollbackRecord, authorize func() error) error {
	for _, account := range desired.Principals.ServiceAccounts() {
		specs := iamBindingsForResource(record.AddedBindings, account.Email)
		if len(specs) == 0 {
			continue
		}
		email := account.Email
		removed, err := client.removePolicyBindings(ctx, client.serviceAccountPolicyReader(command, email), func(path string) iamCommand {
			return iamServiceAccountPolicySetArguments(command, email, path)
		}, documentPrefix+"-"+iamDocumentToken(email), specs, authorize)
		if err != nil {
			return err
		}
		result.RemovedBindings = append(result.RemovedBindings, removed...)
	}
	subnetSpecs := iamBindingsForTarget(record.AddedBindings, IAMBindingTargetSubnetwork)
	if len(subnetSpecs) > 0 {
		removed, err := client.removePolicyBindings(ctx,
			client.subnetPolicyReader(command, desired.configuration.Subnet(), desired.configuration.Region()),
			func(path string) iamCommand {
				return iamSubnetworkPolicySetArguments(command, desired.configuration.Subnet(), desired.configuration.Region(), path)
			}, documentPrefix+"-subnetwork", subnetSpecs, authorize)
		if err != nil {
			return err
		}
		result.RemovedBindings = append(result.RemovedBindings, removed...)
	}
	projectSpecs := iamBindingsForTarget(record.AddedBindings, IAMBindingTargetProject)
	if len(projectSpecs) == 0 {
		return nil
	}
	removed, err := client.removePolicyBindings(ctx, client.projectPolicyReader(command), func(path string) iamCommand {
		return iamProjectPolicySetArguments(command, path)
	}, documentPrefix+"-project", projectSpecs, authorize)
	if err != nil {
		return err
	}
	result.RemovedBindings = append(result.RemovedBindings, removed...)
	return nil
}

func iamAllDesiredBindings(desired IAMIdentitiesDesired) []IAMBindingSpec {
	all := append([]IAMBindingSpec(nil), desired.ProjectBindings...)
	all = append(all, desired.SubnetBindings...)
	return append(all, desired.ServiceAccountBindings...)
}

func (client *IAMClient) removePolicyBindings(ctx context.Context, get iamPolicyRead, set func(string) iamCommand, documentName string, specs []IAMBindingSpec, authorize func() error) ([]IAMBindingSpec, error) {
	for attempt := 1; attempt <= iamEtagAttempts; attempt++ {
		current, err := get(ctx)
		if err != nil {
			return nil, err
		}
		removed := make([]IAMBindingSpec, 0, len(specs))
		for _, spec := range specs {
			if iamPolicyContains(current, spec) {
				removed = append(removed, spec)
			}
		}
		if len(removed) == 0 {
			return []IAMBindingSpec{}, nil
		}
		reduced := iamPolicyWithoutBindings(current, removed)
		result, err := client.setPolicy(ctx, commandContext{}, get, set, documentName+"-"+iamAttemptSuffix(uint64(attempt)), reduced, current.Etag, authorize)
		if err != nil {
			var failure *IAMError
			if errors.As(err, &failure) && failure.kind == IAMFailureConflict {
				continue
			}
			return nil, err
		}
		if !iamEqualPolicyBindings(result, reduced) {
			return nil, iamError(IAMFailureVerification, "policy does not equal the rendered policy after set")
		}
		return removed, nil
	}
	return nil, iamError(IAMFailureConflict, "etag retries exhausted")
}

func (client *IAMClient) restoreRole(ctx context.Context, command commandContext, revision IAMRoleRevision, prior IAMRoleDefinition, documentName string, authorize func() error) error {
	current, err := client.describeRole(ctx, command, prior.ID)
	if err != nil {
		return err
	}
	if !iamEqualRoleObservation(current, revision.After) {
		return iamError(IAMFailureDrift, "updated role changed before rollback")
	}
	document, err := json.Marshal(iamRoleDocument{Title: prior.Title, Description: prior.Description,
		IncludedPermissions: prior.Permissions, Stage: prior.Stage, Etag: current.Etag})
	if err != nil {
		return iamError(IAMFailureInvalid, "role document")
	}
	path, cleanup, err := client.writeDocument(documentName, document)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := authorize(); err != nil {
		return err
	}
	update := iamRoleUpdateArguments(command, prior.ID, path)
	update.write.document = document
	if _, runErr := client.run(ctx, update, false); runErr != nil {
		return runErr
	}
	observed, err := client.describeRole(ctx, command, prior.ID)
	if err != nil || !iamRoleDefinitionMatchesObservation(prior, observed) {
		return iamError(IAMFailureVerification, "restored role does not match prior state")
	}
	return nil
}

func iamBindingsForResource(specs []IAMBindingSpec, resource string) []IAMBindingSpec {
	result := make([]IAMBindingSpec, 0)
	for _, spec := range specs {
		if spec.Target == IAMBindingTargetServiceAccount && spec.Resource == resource {
			result = append(result, spec)
		}
	}
	return result
}

func iamBindingsForTarget(specs []IAMBindingSpec, target IAMBindingTarget) []IAMBindingSpec {
	result := make([]IAMBindingSpec, 0)
	for _, spec := range specs {
		if spec.Target == target {
			result = append(result, spec)
		}
	}
	return result
}

func iamAttemptSuffix(attempt uint64) string { return "a" + strconv.FormatUint(attempt, 10) }

func iamDocumentToken(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:8])
}

// writeDocument creates one exclusive mode-0600 document in the scratch
// directory. The name is deterministic for the operation, step, attempt, and
// content so the rendered argv is reproducible.
func (client *IAMClient) writeDocument(name string, content []byte) (string, func(), error) {
	digest := sha256.Sum256(content)
	path := filepath.Join(client.scratch, "iam-"+name+"-"+hex.EncodeToString(digest[:8])+".json")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, iamDocumentMode)
	if err != nil {
		return "", nil, iamError(IAMFailureInvalid, "scratch document")
	}
	cleanup := func() { _ = os.Remove(path) }
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		cleanup()
		return "", nil, iamError(IAMFailureInvalid, "scratch document")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		cleanup()
		return "", nil, iamError(IAMFailureInvalid, "scratch document")
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", nil, iamError(IAMFailureInvalid, "scratch document")
	}
	return path, cleanup, nil
}

// run executes one rendered command through the sealed boundary. Read-only
// commands must produce no diagnostics; mutation commands may print status
// text, which is discarded.
func (client *IAMClient) run(ctx context.Context, command iamCommand, strictStderr bool) ([]byte, error) {
	// Select the transport before dispatch. With a configured Google identity
	// reads use their own official-client readers and every mutation has a
	// typed official-client form, so nothing here may reach the SDK command;
	// there is no fallback after a native failure.
	if client.googleIdentity != nil {
		if command.write == nil {
			return nil, iamError(IAMFailureInvalid, command.schema)
		}
		return client.runGoogleWrite(ctx, command)
	}
	result, err := client.runner.Run(ctx, runner.Request{
		Executable: client.executable, Arguments: append([]string(nil), command.arguments...),
		Environment: append([]runner.EnvironmentVariable(nil), client.environment...),
		Timeout:     client.commandTimeout, StdoutLimitBytes: iamStdoutLimit, StderrLimitBytes: iamStderrLimit,
	})
	if err != nil {
		source := command.schema
		var failure *processFailure
		if command.schema == iamContextSchema && errors.As(err, &failure) {
			// This error contains only our closed process classification and exit
			// status, never provider output, policy data, or credentials.
			source += " " + failure.Error()
		}
		return nil, iamError(IAMFailureProcess, source)
	}
	if strictStderr && result.Stderr.String() != "" {
		return nil, iamError(IAMFailureProcess, command.schema)
	}
	return append([]byte(nil), result.Stdout...), nil
}
