// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/json"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

//go:embed iam_context.py
var sdkIAMContextProgram string

const iamContextFields = "--format=json(accessTuple,overallAccessState,allowPolicyExplanation.allowAccessState,denyPolicyExplanation.denyAccessState,pabPolicyExplanation.principalAccessBoundaryAccessState)"
const iamContextSchema = "gcloud-560/policytroubleshooter-iam-v3beta"

type sdkIAMContextTarget struct {
	Account string   `json:"account"`
	Project string   `json:"project"`
	Probe   IAMProbe `json:"probe"`
}

func (t sdkIAMContextTarget) valid() bool {
	p := t.Probe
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
	// Bucket names are globally unique. Their project custody is established by
	// the calling configuration/inventory gate, not inferred from this name.
	if p.ResourceService == "storage.googleapis.com" && strings.HasPrefix(p.ResourceName, "projects/_/buckets/") {
		path := strings.TrimPrefix(p.ResourceName, "projects/_/buckets/")
		bucket, _, _ := strings.Cut(path, "/")
		scoped = storageBucketNamePattern.MatchString(bucket)
	}
	return scoped && bootstrap.PermissionResourceContextMatches(bootstrap.PermissionRequirement{
		Permission: p.Permission, FullResourceName: p.FullResourceName, ResourceName: p.ResourceName,
		ResourceType: p.ResourceType, ResourceService: p.ResourceService,
	})
}

func iamContextArguments(common commandContext, probe IAMProbe) iamCommand {
	command := iamTroubleshootArguments(common, probe)
	command.schema = iamContextSchema
	for i, arg := range command.arguments {
		if arg == iamTroubleshootFields {
			command.arguments[i] = iamContextFields
		}
	}
	return command
}

func isSDKIAMContext(args []string) bool {
	return len(args) >= 3 && equalStrings(args[:3], []string{"policy-intelligence", "troubleshoot-policy", "iam"})
}

func parseSDKIAMContext(args []string) (sdkIAMContextTarget, error) {
	fail := func() (sdkIAMContextTarget, error) {
		return sdkIAMContextTarget{}, iamError(IAMFailureInvalid, "contextual permission target")
	}
	if len(args) != 14 || !isSDKIAMContext(args) {
		return fail()
	}
	values := map[string]string{}
	for _, arg := range args[4:] {
		key, value, _ := strings.Cut(arg, "=")
		if _, exists := values[key]; exists {
			return fail()
		}
		values[key] = value
	}
	quiet, ok := values["--quiet"]
	if !ok || quiet != "" || values["--verbosity"] != "error" || values["--format"] != strings.TrimPrefix(iamContextFields, "--format=") {
		return fail()
	}
	target := sdkIAMContextTarget{Account: values["--account"], Project: values["--project"], Probe: IAMProbe{
		Principal: values["--principal-email"], Permission: values["--permission"], FullResourceName: args[3],
		ResourceName: values["--resource-name"], ResourceType: values["--resource-type"], ResourceService: values["--resource-service"],
	}}
	for _, key := range []string{"--quiet", "--verbosity", "--format", "--account", "--project", "--principal-email", "--permission", "--resource-name", "--resource-type", "--resource-service"} {
		delete(values, key)
	}
	if len(values) != 0 || !target.valid() {
		return fail()
	}
	return target, nil
}

func parseIAMContext(raw []byte, target sdkIAMContextTarget) (IAMDecision, error) {
	fail := func() (IAMDecision, error) { return "", errIAMParse }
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
	decision, err := parseIAMDecision(data, p.Principal, p.FullResourceName, p.Permission)
	if err != nil {
		return fail()
	}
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
	return fail()
}

// Keep the first interpreter identity throughout a permission proof. A changed
// runtime must fail; rediscovery must not silently admit its replacement.
func (b *iamSDKBoundary) prepareIAMContext(ctx context.Context) error {
	b.runtime.mutex.Lock()
	defer b.runtime.mutex.Unlock()
	if b.runtime.runtime.root != "" {
		if !b.runtime.runtime.matches(b.runtime.process) {
			return iamError(IAMFailureProcess, "permission interpreter changed")
		}
		return nil
	}
	runtime, err := discoverSDKRuntime(ctx, b.runtime.process, b.runtime.request)
	if err != nil {
		return err
	}
	b.runtime.runtime = runtime
	return nil
}
