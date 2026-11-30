// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const iamContextFields = "--format=json(accessTuple,overallAccessState,allowPolicyExplanation.allowAccessState,denyPolicyExplanation.denyAccessState,pabPolicyExplanation.principalAccessBoundaryAccessState)"
const iamContextSchema = "gcloud-560/policytroubleshooter-iam-v3beta"

type sdkIAMContextTarget struct {
	Account       string   `json:"account"`
	Project       string   `json:"project"`
	Probe         IAMProbe `json:"probe"`
	ProjectNumber string   `json:"projectNumber,omitempty"`
}

var iamTagKeyPattern = regexp.MustCompile(`^tagKeys/[1-9][0-9]{0,19}$`)

func (t sdkIAMContextTarget) valid() bool {
	p := t.Probe
	if t.ProjectNumber != "" && !iamUniqueIDPattern.MatchString(t.ProjectNumber) {
		return false
	}
	if !iamHumanAccountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) ||
		(!iamHumanAccountPattern.MatchString(p.Principal) && !iamServiceAccountEmailPattern.MatchString(p.Principal)) ||
		!iamPermissionPattern.MatchString(p.Permission) || !servicePattern.MatchString(p.ResourceService) ||
		!strings.HasPrefix(p.ResourceType, p.ResourceService+"/") || p.ResourceType == p.ResourceService+"/" {
		return false
	}
	for _, value := range []string{p.FullResourceName, p.ResourceName, p.ResourceType} {
		if iamContainsControlOrSpace(value) || strings.Contains(value, "..") {
			return false
		}
	}
	root := "projects/" + t.Project
	scoped := p.ResourceName == root || strings.HasPrefix(p.ResourceName, root+"/")
	if t.ProjectNumber != "" {
		numeric := "projects/" + t.ProjectNumber
		scoped = scoped || p.ResourceName == numeric || strings.HasPrefix(p.ResourceName, numeric+"/")
	}
	// Bucket names are globally unique. Their project custody is established by
	// the calling configuration/inventory gate, not inferred from this name.
	if p.ResourceService == "storage.googleapis.com" && strings.HasPrefix(p.ResourceName, "projects/_/buckets/") {
		path := strings.TrimPrefix(p.ResourceName, "projects/_/buckets/")
		bucket, _, _ := strings.Cut(path, "/")
		scoped = storageBucketNamePattern.MatchString(bucket)
	}
	// Tag keys are named by global numeric ID. Only the value-create check on a
	// key is admitted; its project custody comes from the original creation.
	if p.ResourceService == "cloudresourcemanager.googleapis.com" && p.ResourceType == "cloudresourcemanager.googleapis.com/TagKey" && p.Permission == "resourcemanager.tagValues.create" {
		scoped = iamTagKeyPattern.MatchString(p.ResourceName)
	}
	if !scoped {
		return false
	}
	if bootstrap.PermissionResourceContextMatches(bootstrap.PermissionRequirement{
		Permission: p.Permission, FullResourceName: p.FullResourceName, ResourceName: p.ResourceName,
		ResourceType: p.ResourceType, ResourceService: p.ResourceService,
	}) {
		return true
	}
	// A firewall does not exist yet. Its create permission is evaluated on the
	// project policy with the exact future firewall condition context. Admit only
	// this closed relation, not arbitrary parent substitution.
	if p.Permission == "compute.firewalls.create" && p.ResourceService == "compute.googleapis.com" && p.ResourceType == "compute.googleapis.com/Firewall" && p.FullResourceName == "//cloudresourcemanager.googleapis.com/projects/"+t.Project {
		name := strings.TrimPrefix(p.ResourceName, "projects/"+t.Project+"/global/firewalls/")
		return name != p.ResourceName && networkNamePattern.MatchString(name)
	}
	if validFutureInstanceContext(t) {
		return true
	}
	// Secret Manager stores IAM on the Secret; the condition context identifies
	// an exact numeric version. This is a closed lookup relation, not a fallback.
	if p.ResourceService != "secretmanager.googleapis.com" || p.ResourceType != "secretmanager.googleapis.com/SecretVersion" {
		return false
	}
	switch p.Permission {
	case "secretmanager.versions.access", "secretmanager.versions.destroy", "secretmanager.versions.disable", "secretmanager.versions.enable":
	default:
		return false
	}
	parent, _, found := strings.Cut(p.ResourceName, "/versions/")
	_, canonical, ok := escrowVersionIdentity(p.ResourceName, parent, t.ProjectNumber)
	return found && ok && canonical == p.ResourceName && p.FullResourceName == "//secretmanager.googleapis.com/"+parent
}

func parseIAMContextWire(raw []byte, target sdkIAMContextTarget) (diskLabelIAMWire, error) {
	fail := func() (diskLabelIAMWire, error) { return diskLabelIAMWire{}, errIAMParse }
	var wire diskLabelIAMWire
	if !target.valid() || decodeProviderJSON(raw, &wire, false) != nil || !backupAuditExactJSON(raw, "conditionContext resource name service type decision accessTuple principal fullResourceName permission overall allow deny boundary") {
		return fail()
	}
	p := target.Probe
	if wire.Context.Resource.Name != p.ResourceName || wire.Context.Resource.Service != p.ResourceService || wire.Context.Resource.Type != p.ResourceType {
		return fail()
	}
	data, err := json.Marshal(wire.Decision)
	if err != nil {
		return fail()
	}
	_, err = parseIAMDecision(data, p.Principal, p.FullResourceName, p.Permission)
	if err != nil {
		return fail()
	}
	return wire, nil
}

func parseIAMContext(raw []byte, target sdkIAMContextTarget) (IAMDecision, error) {
	wire, err := parseIAMContextWire(raw, target)
	if err != nil {
		return "", err
	}
	decision := wire.Decision
	switch decision.Overall {
	case "CAN_ACCESS":
		return IAMDecisionGranted, nil
	case "CANNOT_ACCESS":
		return IAMDecisionNotGranted, nil
	case "UNKNOWN_CONDITIONAL":
		return IAMDecisionUnknownConditional, nil
	case "UNKNOWN_INFO":
		return IAMDecisionUnknownInfoDenied, nil
	}
	return "", errIAMParse
}
