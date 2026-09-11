// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// Permission proofs. gcloud 560 exposes no GA test-iam-permissions verb, so
// every decision is a documented Policy Troubleshooter evaluation for one
// explicit (principal, permission, full resource name, condition context)
// tuple, evaluated as the human account without impersonation. Positive and
// negative decisions are separate rows; UNKNOWN_* results are represented as
// unknown and never satisfy an expectation. Nothing here infers a deny from a
// missing row, a failed command, or a parent-resource decision.
const (
	IAMPermissionMatrixSchemaV1 = "ctrldb.ctrlboard.dev/permission-matrix/v1"
	IAMTroubleshooterAPI        = "policytroubleshooter.googleapis.com"
	IAMProbeResourceName        = "ctrldb-test-probe"
	iamSchemaTroubleshoot       = "gcloud-560/policy-troubleshoot-iam-v1"
	iamTroubleshootFields       = "--format=json(access,errors)"

	iamResourceTypeInstance       = "compute.googleapis.com/Instance"
	iamResourceTypeDisk           = "compute.googleapis.com/Disk"
	iamResourceTypeFirewall       = "compute.googleapis.com/Firewall"
	iamResourceTypeNetwork        = "compute.googleapis.com/Network"
	iamResourceTypeSubnetwork     = "compute.googleapis.com/Subnetwork"
	iamResourceTypeAddress        = "compute.googleapis.com/Address"
	iamResourceTypeResourcePolicy = "compute.googleapis.com/ResourcePolicy"
	iamResourceTypeRouter         = "compute.googleapis.com/Router"
	iamResourceTypeSnapshot       = "compute.googleapis.com/Snapshot"
	iamResourceTypeServiceAccount = "iam.googleapis.com/ServiceAccount"
	iamResourceTypeProject        = "cloudresourcemanager.googleapis.com/Project"
	iamAccessTokenPermission      = "iam.serviceAccounts.getAccessToken"
	iamActAsPermission            = "iam.serviceAccounts.actAs"
)

// IAMDecision is the closed troubleshooter access-state set.
type IAMDecision string

const (
	IAMDecisionGranted            IAMDecision = "granted"
	IAMDecisionNotGranted         IAMDecision = "not-granted"
	IAMDecisionUnknownConditional IAMDecision = "unknown-conditional"
	IAMDecisionUnknownInfoDenied  IAMDecision = "unknown-info-denied"
)

// IAMProbe is one expected decision. FullResourceName is the IAM full
// resource name; ResourceName/Type/Service are the condition context the
// troubleshooter evaluates conditional bindings against.
type IAMProbe struct {
	StepID           string      `json:"stepId"`
	Principal        string      `json:"principal"`
	Permission       string      `json:"permission"`
	FullResourceName string      `json:"fullResourceName"`
	ResourceName     string      `json:"resourceName"`
	ResourceType     string      `json:"resourceType"`
	ResourceService  string      `json:"resourceService"`
	Expected         IAMDecision `json:"expected"`
}

// IAMPermissionDecision is one observed matrix row.
type IAMPermissionDecision struct {
	IAMProbe
	Decision IAMDecision `json:"decision"`
}

// IAMPermissionMatrix is the closed, revision-bound decision matrix.
type IAMPermissionMatrix struct {
	Account    string                  `json:"account"`
	Project    string                  `json:"project"`
	Schema     string                  `json:"schema"`
	Revision   string                  `json:"revision"`
	ObservedAt time.Time               `json:"observedAt"`
	ValidUntil time.Time               `json:"validUntil"`
	Rows       []IAMPermissionDecision `json:"rows"`
}

// IAMProofRequest binds the executing human, explicit project, enabled-API
// observation, immutable manifest projection, and exhaustive inventory from
// which the client derives the closed probe set. Callers cannot supply probes.
type IAMProofRequest struct {
	Account                  string
	Project                  string
	TroubleshooterAPIEnabled bool
	Principals               IAMPrincipalSet
	Configuration            config.HarnessConfiguration
	Preflight                observation.HarnessPreflight
}

// BootstrapPermissionProofRequest binds the pre-plan permission proof to the
// approving human and the exact immutable harness projection. Unlike
// IAMProofRequest it carries no caller-selected probe set or mutation
// authorization: this path is read-only and must run before a plan exists.
type BootstrapPermissionProofRequest struct {
	Account       string
	Configuration config.HarnessConfiguration
	Preflight     observation.HarnessPreflight
}

func iamProbeKey(probe IAMProbe) string {
	return strings.Join([]string{probe.StepID, probe.Principal, probe.Permission, probe.FullResourceName, probe.ResourceName, probe.ResourceType, probe.ResourceService}, "\x00")
}

func iamSortProbes(probes []IAMProbe) {
	sort.SliceStable(probes, func(i, j int) bool { return iamProbeKey(probes[i]) < iamProbeKey(probes[j]) })
}

func iamValidateProbe(probe IAMProbe, project string) error {
	if !iamHumanAccountPattern.MatchString(probe.Principal) && !iamServiceAccountEmailPattern.MatchString(probe.Principal) {
		return iamError(IAMFailureInvalid, "probe principal")
	}
	if !iamPermissionPattern.MatchString(probe.Permission) || probe.StepID == "" {
		return iamError(IAMFailureInvalid, "probe permission")
	}
	projectRoot := "projects/" + project
	if probe.FullResourceName != "//"+probe.ResourceService+"/"+probe.ResourceName ||
		(probe.ResourceName != projectRoot && !strings.HasPrefix(probe.ResourceName, projectRoot+"/")) ||
		!servicePattern.MatchString(probe.ResourceService) ||
		!strings.HasPrefix(probe.ResourceType, probe.ResourceService+"/") || iamContainsControlOrSpace(probe.FullResourceName) ||
		iamContainsControlOrSpace(probe.ResourceName) || iamContainsControlOrSpace(probe.ResourceType) {
		return iamError(IAMFailureInvalid, "probe resource")
	}
	if probe.Expected != IAMDecisionGranted && probe.Expected != IAMDecisionNotGranted {
		return iamError(IAMFailureInvalid, "probe expectation")
	}
	return nil
}

func iamValidateProbes(probes []IAMProbe, project string) error {
	if len(probes) == 0 {
		return iamError(IAMFailureInvalid, "probes")
	}
	seen := make(map[string]struct{}, len(probes))
	for _, probe := range probes {
		if err := iamValidateProbe(probe, project); err != nil {
			return err
		}
		key := iamProbeKey(probe)
		if _, duplicate := seen[key]; duplicate {
			return iamError(IAMFailureInvalid, "duplicate probe")
		}
		seen[key] = struct{}{}
	}
	return nil
}

func iamTroubleshootArguments(ctx commandContext, probe IAMProbe) iamCommand {
	return iamCommand{iamSchemaTroubleshoot, globalArguments(ctx, "policy-troubleshoot", "iam", probe.FullResourceName,
		"--principal-email="+probe.Principal, "--permission="+probe.Permission, "--resource-name="+probe.ResourceName,
		"--resource-type="+probe.ResourceType, "--resource-service="+probe.ResourceService, iamTroubleshootFields)}
}

type iamTroubleshootWire struct {
	Access string            `json:"access"`
	Errors []json.RawMessage `json:"errors"`
}

// iamParseTroubleshoot maps the documented access state. A response carrying
// evaluation errors is incomplete evidence and is rejected outright.
func iamParseTroubleshoot(data []byte) (IAMDecision, error) {
	var wire iamTroubleshootWire
	if err := decodeProviderJSON(data, &wire, false); err != nil || len(wire.Errors) != 0 {
		return "", errIAMParse
	}
	switch wire.Access {
	case "GRANTED":
		return IAMDecisionGranted, nil
	case "NOT_GRANTED":
		return IAMDecisionNotGranted, nil
	case "UNKNOWN_CONDITIONAL":
		return IAMDecisionUnknownConditional, nil
	case "UNKNOWN_INFO_DENIED":
		return IAMDecisionUnknownInfoDenied, nil
	default:
		return "", errIAMParse
	}
}

// ProvePermissions evaluates every probe exactly once and returns the
// canonical matrix. It runs only under a validated T5 or T8 authorization
// and requires the explicit enabled observation of the troubleshooter API.
func (client *IAMClient) ProvePermissions(ctx context.Context, authorization IAMMutationAuthorization, intent bootstrap.StepIntent, request IAMProofRequest) (IAMPermissionMatrix, error) {
	if client == nil || ctx == nil {
		return IAMPermissionMatrix{}, iamError(IAMFailureInvalid, "client")
	}
	if intent.Kind != bootstrap.IntentIdentities && intent.Kind != bootstrap.IntentIsolationGate {
		return IAMPermissionMatrix{}, iamError(IAMFailureAuthorization, "intent kind")
	}
	if err := authorization.validate(intent, intent.Kind); err != nil {
		return IAMPermissionMatrix{}, err
	}
	if !iamHumanAccountPattern.MatchString(request.Account) || !iamProjectIDPattern.MatchString(request.Project) {
		return IAMPermissionMatrix{}, iamError(IAMFailureInvalid, "proof context")
	}
	if !request.TroubleshooterAPIEnabled {
		return IAMPermissionMatrix{}, iamError(IAMFailureInvalid, "troubleshooter API observation")
	}
	if request.Principals.Project != request.Project || request.Principals.Human.Email != request.Account {
		return IAMPermissionMatrix{}, iamError(IAMFailureInvalid, "proof principals")
	}
	deadline := authorization.AuthorizationValidUntil
	if deadline.IsZero() {
		deadline = authorization.ValidUntil
	}
	now := client.clock().UTC()
	if !iamValidUTC(now) || now.Before(authorization.Now) || !now.Before(deadline) ||
		request.Preflight.Account() != request.Account || request.Preflight.Project() != request.Project ||
		request.Preflight.Region() != request.Configuration.Region() || request.Preflight.Zone() != request.Configuration.Zone() ||
		authorization.ObservationRevision != request.Preflight.Revision() ||
		!authorization.ObservedAt.Equal(request.Preflight.ObservedAt()) || !authorization.ValidUntil.Equal(request.Preflight.ValidUntil()) ||
		!request.Preflight.FreshAt(now) {
		return IAMPermissionMatrix{}, iamError(IAMFailureAuthorization, "proof context freshness")
	}
	probes, err := IAMExpectedProbes(request.Principals, request.Configuration, request.Preflight, intent.StepID)
	if err != nil {
		return IAMPermissionMatrix{}, iamError(IAMFailureInvalid, "closed proof request")
	}
	observedAt := now
	rows, err := client.evaluateProbes(ctx, commandContext{account: request.Account, project: request.Project}, probes, authorization.Now, deadline)
	if err != nil {
		return IAMPermissionMatrix{}, err
	}
	matrix := IAMPermissionMatrix{Account: request.Account, Project: request.Project, Schema: IAMPermissionMatrixSchemaV1,
		ObservedAt: observedAt, ValidUntil: observedAt.Add(observation.MaxEvidenceLifetime), Rows: rows}
	matrix.ValidUntil = earliestVerifiedClaimDeadline(matrix.ValidUntil, deadline, request.Preflight.ValidUntil())
	revision, err := iamMatrixRevision(matrix)
	if err != nil {
		return IAMPermissionMatrix{}, iamError(IAMFailureInvalid, "matrix revision")
	}
	matrix.Revision = revision
	verifiedAt := client.clock().UTC()
	if !iamValidUTC(verifiedAt) || verifiedAt.Before(observedAt) || !verifiedAt.Before(deadline) {
		return matrix, iamError(IAMFailureAuthorization, "proof authorization expired or clock regressed")
	}
	if err := ValidateIAMPermissionMatrix(probes, matrix, request.Account, request.Project, verifiedAt); err != nil {
		return matrix, err
	}
	return matrix, nil
}

// ProveBootstrapPermissions evaluates the compiler-owned complete forward
// permission catalogue for the approving human. Every tuple must be granted;
// denied, unknown, malformed, missing, or failed evaluations stop planning.
func (client *IAMClient) ProveBootstrapPermissions(ctx context.Context, request BootstrapPermissionProofRequest) (bootstrap.PermissionEvidence, error) {
	if client == nil || ctx == nil {
		return bootstrap.PermissionEvidence{}, iamError(IAMFailureInvalid, "client")
	}
	project := request.Configuration.Project()
	now := client.clock().UTC()
	if !iamHumanAccountPattern.MatchString(request.Account) || !iamProjectIDPattern.MatchString(project) ||
		!iamValidUTC(now) || request.Preflight.Account() != request.Account || request.Preflight.Project() != project ||
		request.Preflight.Region() != request.Configuration.Region() || request.Preflight.Zone() != request.Configuration.Zone() ||
		!request.Preflight.Exhaustive() || !request.Preflight.FreshAt(now) ||
		request.Preflight.APIState(IAMTroubleshooterAPI) != observation.APIEnabled {
		return bootstrap.PermissionEvidence{}, iamError(IAMFailureAuthorization, "bootstrap proof context")
	}
	expected, err := bootstrap.ExpectedPermissionGrants(request.Configuration, request.Account)
	if err != nil || len(expected) == 0 {
		return bootstrap.PermissionEvidence{}, iamError(IAMFailureInvalid, "bootstrap permission catalogue")
	}
	probes := make([]IAMProbe, len(expected))
	for index, grant := range expected {
		if !grant.Granted || grant.Principal != request.Account || grant.Identity != domain.IdentityHuman ||
			grant.FullResourceName != "//"+grant.ResourceService+"/"+grant.ResourceName {
			return bootstrap.PermissionEvidence{}, iamError(IAMFailureInvalid, "bootstrap permission tuple")
		}
		probes[index] = IAMProbe{
			StepID: grant.StepID, Principal: grant.Principal, Permission: grant.Permission,
			FullResourceName: grant.FullResourceName, ResourceName: grant.ResourceName,
			ResourceType: grant.ResourceType, ResourceService: grant.ResourceService,
			Expected: IAMDecisionGranted,
		}
	}
	deadline := now.Add(observation.MaxEvidenceLifetime)
	if request.Preflight.ValidUntil().Before(deadline) {
		deadline = request.Preflight.ValidUntil().UTC()
	}
	if !now.Before(deadline) {
		return bootstrap.PermissionEvidence{}, iamError(IAMFailureAuthorization, "bootstrap proof freshness")
	}
	rows, err := client.evaluateProbes(ctx, commandContext{account: request.Account, project: project}, probes, now, deadline)
	if err != nil {
		return bootstrap.PermissionEvidence{}, err
	}
	if len(rows) != len(expected) {
		return bootstrap.PermissionEvidence{}, iamError(IAMFailureVerification, "bootstrap proof row count")
	}
	for index, row := range rows {
		if row.IAMProbe != probes[index] || row.Decision != IAMDecisionGranted {
			return bootstrap.PermissionEvidence{}, iamError(IAMFailureVerification, "bootstrap permission not granted")
		}
	}
	evidence := bootstrap.PermissionEvidence{
		Account: request.Account, Project: project, Schema: bootstrap.PermissionEvidenceSchemaV2,
		ObservedAt: now, ValidUntil: deadline, Grants: append([]bootstrap.PermissionGrant(nil), expected...),
	}
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return bootstrap.PermissionEvidence{}, iamError(IAMFailureInvalid, "bootstrap proof revision")
	}
	digest := sha256.Sum256(encoded)
	evidence.Revision = hex.EncodeToString(digest[:])
	verifiedAt := client.clock().UTC()
	if !iamValidUTC(verifiedAt) || verifiedAt.Before(now) || !verifiedAt.Before(deadline) {
		return bootstrap.PermissionEvidence{}, iamError(IAMFailureAuthorization, "bootstrap proof expired or clock regressed")
	}
	return evidence, nil
}

func (client *IAMClient) evaluateProbes(
	ctx context.Context,
	command commandContext,
	probes []IAMProbe,
	notBefore, deadline time.Time,
) ([]IAMPermissionDecision, error) {
	rows := make([]IAMPermissionDecision, 0, len(probes))
	for _, probe := range probes {
		now := client.clock().UTC()
		if !iamValidUTC(now) || now.Before(notBefore) || !now.Before(deadline) {
			return nil, iamError(IAMFailureAuthorization, "proof authorization expired or clock regressed")
		}
		output, err := client.run(ctx, iamTroubleshootArguments(command, probe), true)
		if err != nil {
			return nil, err
		}
		decision, parseErr := iamParseTroubleshoot(output)
		if parseErr != nil {
			return nil, iamError(IAMFailureSchema, iamSchemaTroubleshoot)
		}
		rows = append(rows, IAMPermissionDecision{IAMProbe: probe, Decision: decision})
	}
	return rows, nil
}

func iamMatrixRevision(matrix IAMPermissionMatrix) (string, error) {
	matrix.Revision = ""
	encoded, err := json.Marshal(matrix)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// ValidateIAMPermissionMatrix proves that a matrix is the fresh, exact,
// revision-bound answer to the expected probe set: every expected tuple
// exactly once in canonical order, no extra, duplicate, cross-project, or
// cross-principal row, and every decision equal to its expectation. Unknown
// decisions never satisfy an expectation.
func ValidateIAMPermissionMatrix(expected []IAMProbe, matrix IAMPermissionMatrix, account, project string, now time.Time) error {
	if matrix.Schema != IAMPermissionMatrixSchemaV1 || matrix.Account != account || matrix.Project != project ||
		!iamHumanAccountPattern.MatchString(account) || !iamProjectIDPattern.MatchString(project) {
		return iamError(IAMFailureVerification, "matrix context")
	}
	if !iamValidUTC(matrix.ObservedAt) || !iamValidUTC(matrix.ValidUntil) || !iamValidUTC(now) ||
		!matrix.ObservedAt.Before(matrix.ValidUntil) || matrix.ValidUntil.Sub(matrix.ObservedAt) > observation.MaxEvidenceLifetime ||
		now.Before(matrix.ObservedAt) || !now.Before(matrix.ValidUntil) {
		return iamError(IAMFailureVerification, "matrix freshness")
	}
	revision, err := iamMatrixRevision(matrix)
	if err != nil || revision != matrix.Revision || !iamSHA256Pattern.MatchString(matrix.Revision) {
		return iamError(IAMFailureVerification, "matrix revision")
	}
	if err := iamValidateProbes(expected, project); err != nil {
		return iamError(IAMFailureVerification, "expected probes")
	}
	canonical := append([]IAMProbe(nil), expected...)
	iamSortProbes(canonical)
	if len(matrix.Rows) != len(canonical) {
		return iamError(IAMFailureVerification, "matrix row count")
	}
	for index, row := range matrix.Rows {
		if row.IAMProbe != canonical[index] {
			return iamError(IAMFailureVerification, "matrix row does not match the expected tuple in canonical order")
		}
		if row.Decision != row.Expected {
			return iamError(IAMFailureVerification, "matrix decision does not match the expectation")
		}
	}
	return nil
}

// IAMExpectedProbes derives the closed T5/T8 expectation matrix from the
// catalog, manifest projection, and exact discovered inventory. It covers
// positive resource or project scopes, denies project-level fallback for
// name-scoped permissions, rejects cross-role extras, checks every discovered
// non-harness peer and permanent harness firewall, and explicitly denies the
// adjacent unsupported mutation families.
func IAMExpectedProbes(principals IAMPrincipalSet, configuration config.HarnessConfiguration, preflight observation.HarnessPreflight, stepID string) ([]IAMProbe, error) {
	if err := iamValidatePrincipalSet(principals, configuration); err != nil {
		return nil, err
	}
	if preflight.Account() != principals.Human.Email || preflight.Project() != principals.Project ||
		preflight.Region() != configuration.Region() || preflight.Zone() != configuration.Zone() || !preflight.Exhaustive() {
		return nil, iamError(IAMFailureInvalid, "preflight binding")
	}
	builder := iamProbeBuilder{project: principals.Project, zone: configuration.Zone(), region: configuration.Region(), stepID: stepID}
	operator := iamCombinedProbeRole(IAMTestOperatorRole(), IAMTestOperatorSupportRole(), IAMTestSubnetUserRole())
	destructive := iamCombinedProbeRole(IAMTestDestructiveRole(), IAMTestDestructiveSupportRole())
	builder.addRoleProbes(principals.TestOperator, operator, destructive, configuration, preflight)
	builder.addRoleProbes(principals.TestDestructive, destructive, operator, configuration, preflight)
	builder.addRoleProbes(principals.TestWipe, destructive, operator, configuration, preflight)
	builder.addServiceAccountProbes(principals)
	builder.addUnsupportedMutationDenials(principals)
	if err := iamValidateProbes(builder.probes, principals.Project); err != nil {
		return nil, err
	}
	iamSortProbes(builder.probes)
	return builder.probes, nil
}

func iamCombinedProbeRole(definitions ...IAMRoleDefinition) IAMRoleDefinition {
	seen := make(map[string]struct{})
	permissions := make([]string, 0)
	for _, definition := range definitions {
		for _, permission := range definition.Permissions {
			if _, exists := seen[permission]; exists {
				continue
			}
			seen[permission] = struct{}{}
			permissions = append(permissions, permission)
		}
	}
	sort.Strings(permissions)
	return IAMRoleDefinition{Permissions: permissions}
}

func (builder *iamProbeBuilder) addUnsupportedMutationDenials(principals IAMPrincipalSet) {
	type deniedMutation struct {
		permission, service, resourceType, resourceName string
	}
	project := "projects/" + builder.project
	compute := func(scope, collection, name string) string {
		return iamComputeResourceName(builder.project, scope, collection, name)
	}
	denied := []deniedMutation{
		{"compute.addresses.create", iamComputeService, iamResourceTypeAddress, compute("regions/"+builder.region, "addresses", IAMProbeResourceName)},
		{"compute.addresses.delete", iamComputeService, iamResourceTypeAddress, compute("regions/"+builder.region, "addresses", IAMProbeResourceName)},
		{"compute.networks.create", iamComputeService, iamResourceTypeNetwork, compute("global", "networks", IAMProbeResourceName)},
		{"compute.networks.delete", iamComputeService, iamResourceTypeNetwork, compute("global", "networks", IAMProbeResourceName)},
		{"compute.resourcePolicies.create", iamComputeService, iamResourceTypeResourcePolicy, compute("regions/"+builder.region, "resourcePolicies", IAMProbeResourceName)},
		{"compute.resourcePolicies.delete", iamComputeService, iamResourceTypeResourcePolicy, compute("regions/"+builder.region, "resourcePolicies", IAMProbeResourceName)},
		{"compute.routers.create", iamComputeService, iamResourceTypeRouter, compute("regions/"+builder.region, "routers", IAMProbeResourceName)},
		{"compute.routers.delete", iamComputeService, iamResourceTypeRouter, compute("regions/"+builder.region, "routers", IAMProbeResourceName)},
		{"compute.snapshots.create", iamComputeService, iamResourceTypeSnapshot, compute("global", "snapshots", IAMProbeResourceName)},
		{"compute.snapshots.delete", iamComputeService, iamResourceTypeSnapshot, compute("global", "snapshots", IAMProbeResourceName)},
		{"compute.subnetworks.create", iamComputeService, iamResourceTypeSubnetwork, compute("regions/"+builder.region, "subnetworks", IAMProbeResourceName)},
		{"compute.subnetworks.delete", iamComputeService, iamResourceTypeSubnetwork, compute("regions/"+builder.region, "subnetworks", IAMProbeResourceName)},
		{"iam.roles.create", "cloudresourcemanager.googleapis.com", iamResourceTypeProject, project},
		{"iam.roles.delete", "cloudresourcemanager.googleapis.com", iamResourceTypeProject, project},
		{"iam.serviceAccountKeys.create", iamIAMService, iamResourceTypeServiceAccount, project + "/serviceAccounts/" + principals.TestOperator.Email},
		{"iam.serviceAccountKeys.delete", iamIAMService, iamResourceTypeServiceAccount, project + "/serviceAccounts/" + principals.TestOperator.Email},
		{"iam.serviceAccounts.create", "cloudresourcemanager.googleapis.com", iamResourceTypeProject, project},
		{"iam.serviceAccounts.delete", iamIAMService, iamResourceTypeServiceAccount, project + "/serviceAccounts/" + principals.TestOperator.Email},
		{"cloudscheduler.jobs.create", "cloudresourcemanager.googleapis.com", iamResourceTypeProject, project},
		{"cloudscheduler.jobs.delete", "cloudscheduler.googleapis.com", "cloudscheduler.googleapis.com/Job", project + "/locations/" + builder.region + "/jobs/" + IAMProbeResourceName},
		{"run.jobs.create", "cloudresourcemanager.googleapis.com", iamResourceTypeProject, project},
		{"run.jobs.delete", "run.googleapis.com", "run.googleapis.com/Job", project + "/locations/" + builder.region + "/jobs/" + IAMProbeResourceName},
		{"storage.buckets.create", "cloudresourcemanager.googleapis.com", iamResourceTypeProject, project},
	}
	for _, principal := range []IAMPrincipal{principals.TestOperator, principals.TestDestructive, principals.TestWipe} {
		for _, item := range denied {
			builder.add(principal, item.permission, item.service, item.resourceType, item.resourceName, IAMDecisionNotGranted)
		}
	}
}

type iamProbeBuilder struct {
	project, zone, region, stepID string
	probes                        []IAMProbe
}

func (builder *iamProbeBuilder) add(principal IAMPrincipal, permission, service, resourceType, resourceName string, expected IAMDecision) {
	builder.probes = append(builder.probes, IAMProbe{
		StepID: builder.stepID, Principal: principal.Email, Permission: permission, FullResourceName: "//" + service + "/" + resourceName,
		ResourceName: resourceName, ResourceType: resourceType, ResourceService: service, Expected: expected,
	})
}

// permissionTarget maps a catalog permission to its condition-context kind
// and the probe resource name for a positive decision.
func (builder *iamProbeBuilder) permissionTarget(permission string, configuration config.HarnessConfiguration) (resourceType, probeName string, ok bool) {
	family := permission[:strings.LastIndexByte(permission, '.')]
	if iamProjectScopedSupportPermission(permission) {
		return iamResourceTypeProject, "projects/" + builder.project, true
	}
	switch family {
	case "compute.instances":
		return iamResourceTypeInstance, iamComputeResourceName(builder.project, "zones/"+builder.zone, "instances", IAMProbeResourceName), true
	case "compute.disks":
		return iamResourceTypeDisk, iamComputeResourceName(builder.project, "zones/"+builder.zone, "disks", IAMProbeResourceName), true
	case "compute.firewalls":
		return iamResourceTypeFirewall, iamComputeResourceName(builder.project, "global", "firewalls", IAMProbeResourceName), true
	case "compute.networks":
		return iamResourceTypeNetwork, iamComputeResourceName(builder.project, "global", "networks", configuration.VPC()), true
	case "compute.subnetworks":
		return iamResourceTypeSubnetwork, iamComputeResourceName(builder.project, "regions/"+builder.region, "subnetworks", configuration.Subnet()), true
	case "compute.zoneOperations":
		return "compute.googleapis.com/Operation", "projects/" + builder.project + "/zones/" + builder.zone + "/operations/" + IAMProbeResourceName, true
	case "compute.regionOperations":
		return "compute.googleapis.com/Operation", "projects/" + builder.project + "/regions/" + builder.region + "/operations/" + IAMProbeResourceName, true
	case "compute.globalOperations":
		return "compute.googleapis.com/Operation", "projects/" + builder.project + "/global/operations/" + IAMProbeResourceName, true
	}
	return "", "", false
}

func iamProjectScopedSupportPermission(permission string) bool {
	switch permission {
	case "compute.disks.list", "compute.firewalls.list", "compute.globalOperations.get",
		"compute.instances.list", "compute.networks.get", "compute.networks.updatePolicy",
		"compute.regionOperations.get", "compute.subnetworks.get", "compute.zoneOperations.get":
		return true
	default:
		return false
	}
}

func (builder *iamProbeBuilder) addRoleProbes(principal IAMPrincipal, granted, other IAMRoleDefinition, configuration config.HarnessConfiguration, preflight observation.HarnessPreflight) {
	for _, permission := range granted.Permissions {
		resourceType, name, ok := builder.permissionTarget(permission, configuration)
		if !ok {
			continue
		}
		builder.add(principal, permission, iamProbeService(resourceType), resourceType, name, IAMDecisionGranted)
		if resourceType != iamResourceTypeProject {
			builder.add(principal, permission, "cloudresourcemanager.googleapis.com", iamResourceTypeProject,
				"projects/"+builder.project, IAMDecisionNotGranted)
		}
		builder.addProductionDenials(principal, permission, resourceType, preflight)
	}
	for _, permission := range other.Permissions {
		if sort.SearchStrings(granted.Permissions, permission) < len(granted.Permissions) && granted.Permissions[sort.SearchStrings(granted.Permissions, permission)] == permission {
			continue
		}
		resourceType, name, ok := builder.permissionTarget(permission, configuration)
		if !ok {
			continue
		}
		builder.add(principal, permission, iamProbeService(resourceType), resourceType, name, IAMDecisionNotGranted)
	}
}

// addProductionDenials expects every catalog permission denied on every
// discovered same-kind resource outside the harness namespace and, for
// firewalls, on the two permanent harness rules.
func (builder *iamProbeBuilder) addProductionDenials(principal IAMPrincipal, permission, resourceType string, preflight observation.HarnessPreflight) {
	kind, scope := iamObservationKind(resourceType)
	if kind == "" {
		return
	}
	for _, resource := range preflight.Resources() {
		if resource.Kind != kind || resource.Project != builder.project || strings.HasPrefix(resource.Name, IAMTestResourcePrefix) {
			continue
		}
		builder.add(principal, permission, iamComputeService, resourceType, iamComputeResourceName(builder.project, iamScopePath(scope, resource.Location), string(iamCollection(kind)), resource.Name), IAMDecisionNotGranted)
	}
	if resourceType == iamResourceTypeFirewall {
		for _, permanent := range []string{iamPermanentIAPFirewall, iamPermanentInternalFirewall} {
			builder.add(principal, permission, iamComputeService, resourceType, iamComputeResourceName(builder.project, "global", "firewalls", permanent), IAMDecisionNotGranted)
		}
	}
}

const iamComputeService = "compute.googleapis.com"

func iamProbeService(resourceType string) string {
	if resourceType == iamResourceTypeProject {
		return "cloudresourcemanager.googleapis.com"
	}
	return iamComputeService
}

func iamObservationKind(resourceType string) (observation.ResourceKind, string) {
	switch resourceType {
	case iamResourceTypeInstance:
		return observation.ResourceInstance, "zones"
	case iamResourceTypeDisk:
		return observation.ResourceDisk, "zones"
	case iamResourceTypeFirewall:
		return observation.ResourceFirewall, "global"
	case iamResourceTypeNetwork:
		return observation.ResourceNetwork, "global"
	case iamResourceTypeSubnetwork:
		return observation.ResourceSubnetwork, "regions"
	}
	return "", ""
}

func iamCollection(kind observation.ResourceKind) string {
	switch kind {
	case observation.ResourceInstance:
		return "instances"
	case observation.ResourceDisk:
		return "disks"
	case observation.ResourceFirewall:
		return "firewalls"
	case observation.ResourceNetwork:
		return "networks"
	default:
		return "subnetworks"
	}
}

func iamScopePath(scope, location string) string {
	if scope == "global" {
		return "global"
	}
	return scope + "/" + location
}

// addServiceAccountProbes expects actAs for the test operator only on the VM
// identity and token creation for the human only on the two impersonated
// identities. The CI principal is a workload identity the troubleshooter
// cannot evaluate; its binding is proven by policy equality in T5.
func (builder *iamProbeBuilder) addServiceAccountProbes(principals IAMPrincipalSet) {
	name := func(account IAMPrincipal) string {
		return "projects/" + builder.project + "/serviceAccounts/" + account.Email
	}
	for _, account := range principals.ServiceAccounts() {
		expected := IAMDecisionNotGranted
		if account.Role == IAMPrincipalTestVM {
			expected = IAMDecisionGranted
		}
		builder.add(principals.TestOperator, iamActAsPermission, iamIAMService, iamResourceTypeServiceAccount, name(account), expected)
		builder.add(principals.TestDestructive, iamActAsPermission, iamIAMService, iamResourceTypeServiceAccount, name(account), IAMDecisionNotGranted)
		tokenExpected := IAMDecisionNotGranted
		if account.Role == IAMPrincipalTestOperator || account.Role == IAMPrincipalTestDestructive {
			tokenExpected = IAMDecisionGranted
		}
		builder.add(principals.Human, iamAccessTokenPermission, iamIAMService, iamResourceTypeServiceAccount, name(account), tokenExpected)
	}
}

const iamIAMService = "iam.googleapis.com"
