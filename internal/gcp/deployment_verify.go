// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

var errDeploymentVerify = errors.New("deployment verification incomplete; it reads only a completed deployment's own records and the provider, and changes nothing")

// verifyRefusal names, in fixed text, the record or read that stopped a
// verification.
func verifyRefusal(stage string) error { return fmt.Errorf("%w: %s", errDeploymentVerify, stage) }

// VerifyOptions name the completed deployment.
type VerifyOptions struct {
	Directory        control.StateDirectory
	ApplyOperationID string
}

// VerifyCheck is one follow-up observation: verified, pending or failed.
type VerifyCheck struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// DeploymentVerification is the follow-up proof apply no longer waits for:
// the DR mirror's first run, the host's own heartbeat and the installed alert
// policies, and that apply's firewall rules and backup tag bindings are still
// in place. A pending or failed check is reported; nothing is torn down,
// retried or replaced.
type DeploymentVerification struct {
	Schema      string      `json:"schema"`
	Environment string      `json:"environment"`
	OperationID string      `json:"operationId"`
	CheckedAt   time.Time   `json:"checkedAt"`
	DRCopy      DRCopyCheck `json:"drCopy"`
	Heartbeat   VerifyCheck `json:"heartbeat"`
	Alerts      VerifyCheck `json:"alerts"`
	Firewalls   VerifyCheck `json:"firewalls"`
	BackupTags  VerifyCheck `json:"backupTags"`
}

// Verified reports whether every follow-up check passed.
func (v DeploymentVerification) Verified() bool {
	return v.DRCopy.State == "verified" && v.Heartbeat.State == "verified" && v.Alerts.State == "verified" &&
		v.Firewalls.State == "verified" && v.BackupTags.State == "verified"
}

// Failed reports whether any follow-up check failed.
func (v DeploymentVerification) Failed() bool {
	return v.DRCopy.State == "failed" || v.Heartbeat.State == "failed" || v.Alerts.State == "failed" ||
		v.Firewalls.State == "failed" || v.BackupTags.State == "failed"
}

// verifyFirewall is one firewall rule apply created, with the provider's
// readback apply verified after creating it.
type verifyFirewall struct {
	resource provision.TeardownResource
	created  json.RawMessage
}

type verifyRecords struct {
	approval      control.DeploymentApproval
	configuration config.ProvisioningConfiguration
	number        string
	dr            DeploymentDRTransfer
	monitoring    DeploymentMonitoring
	completedAt   time.Time
}

// verifyResources are apply's firewall rules and backup tag bindings, by the
// identities apply recorded (the inventory teardown uses).
type verifyResources struct {
	firewalls   []verifyFirewall
	tagBindings []provision.TeardownResource
}

func readVerifyResources(directory control.StateDirectory, operation string) (verifyResources, error) {
	fail := func(record string) (verifyResources, error) {
		return verifyResources{}, verifyRefusal("records > " + record)
	}
	read := func(name string, out any) bool {
		raw, err := directory.ReadRecord(name, control.MaxEnvelopeBytes)
		return err == nil && json.Unmarshal(raw, out) == nil
	}
	gate := "deployment-storage-admission-" + operation
	var r verifyResources
	resources, _, err := readTeardownRecords(directory, operation, false)
	if err != nil {
		// The inventory names the record it could not read.
		return fail("resource inventory > " + strings.TrimPrefix(err.Error(), errTeardownInventory.Error()+": "))
	}
	for _, resource := range resources {
		switch resource.Kind {
		case "compute-firewall-application":
			var firewall DeploymentApplicationFirewall
			if !read(gate+".application-firewall-verified.json", &firewall) || firewall.ID != resource.ID || len(firewall.Readback) == 0 {
				return fail("application firewall")
			}
			r.firewalls = append(r.firewalls, verifyFirewall{resource, firewall.Readback})
		case "compute-firewall-admin":
			var verified struct {
				Schema string
				Proof  json.RawMessage
			}
			var proof struct{ Readback map[string]json.RawMessage }
			if !read("deployment-admin-firewall-"+operation+"-admin-firewall.verified.json", &verified) || !strings.HasSuffix(verified.Schema, "VerifiedV1") ||
				json.Unmarshal(verified.Proof, &proof) != nil || len(proof.Readback["Firewall"]) == 0 {
				return fail("admin firewall")
			}
			r.firewalls = append(r.firewalls, verifyFirewall{resource, proof.Readback["Firewall"]})
		case "tag-binding":
			r.tagBindings = append(r.tagBindings, resource)
		}
	}
	if len(r.firewalls) != 2 || len(r.tagBindings) != 2 {
		return fail(fmt.Sprintf("resource inventory > %d firewall rules and %d backup tag bindings recorded, want 2 and 2", len(r.firewalls), len(r.tagBindings)))
	}
	return r, nil
}

func readVerifyRecords(directory control.StateDirectory, operation string) (verifyRecords, error) {
	fail := func(record string) (verifyRecords, error) {
		return verifyRecords{}, verifyRefusal("records > " + record)
	}
	raw, err := directory.ReadRecord("deployment-approval-"+operation+".json", control.MaxEnvelopeBytes)
	if err != nil {
		return fail("apply approval")
	}
	approval, err := control.ParseDeploymentApproval(raw)
	if err != nil || approval.WorkflowID() != domain.ProvisioningWorkflowID || approval.Scope().OperationID != operation {
		return fail("apply approval")
	}
	read := func(name string, out any) bool {
		raw, err := directory.ReadRecord(name, control.MaxEnvelopeBytes)
		return err == nil && json.Unmarshal(raw, out) == nil
	}
	gate := "deployment-storage-admission-" + operation
	var r verifyRecords
	var terminal DeploymentCompletion
	if !read(gate+".deployment-terminal-result.json", &terminal) || terminal.Schema != "DeploymentCompletionV1" || terminal.OperationID != operation {
		return fail("terminal result (apply not completed)")
	}
	if !read(gate+".dr-transfer-created.json", &r.dr) {
		return fail("DR copy job")
	}
	if !read(gate+".monitoring-installed.json", &r.monitoring) || r.monitoring.Schema != "DeploymentMonitoringV2" || !monitoringVMLabel.MatchString(r.monitoring.VM) {
		return fail("monitoring")
	}
	var plan struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	number, err := approval.ReviewedProjectNumber()
	if err != nil || json.Unmarshal(approval.PlanJSON(), &plan) != nil {
		return fail("apply plan")
	}
	document, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		return fail("apply manifest")
	}
	if r.configuration, err = config.ProvisioningConfigurationFromManifest(document); err != nil {
		return fail("apply manifest")
	}
	r.approval, r.number, r.completedAt = approval, number, terminal.CompletedAt
	return r, nil
}

// VerifyDeployment observes, read-only, what apply leaves to follow up.
func (c *ReadClient) VerifyDeployment(ctx context.Context, o VerifyOptions) (DeploymentVerification, error) {
	var v DeploymentVerification
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil {
		return v, verifyRefusal("inputs")
	}
	// Verify observes the provider now; it never serves an earlier read.
	ctx = withFreshReads(ctx)
	records, err := readVerifyRecords(o.Directory, o.ApplyOperationID)
	if err != nil {
		return v, err
	}
	resources, err := readVerifyResources(o.Directory, o.ApplyOperationID)
	if err != nil {
		return v, err
	}
	scope := records.approval.Scope()
	settings, err := drTransferConfiguration(records.configuration)
	if err != nil {
		return v, verifyRefusal("DR copy settings")
	}
	common, err := c.readSDKIdentity(ctx, commandContext{account: scope.Account, project: scope.Project})
	if err != nil {
		return v, verifyRefusal("provider identity")
	}
	if common.projectNumber != records.number {
		return v, verifyRefusal("provider identity > project number differs from the apply")
	}
	request := func(limit int64) runner.Request {
		return runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: limit, StderrLimitBytes: readStderrLimit}
	}
	v = DeploymentVerification{Schema: "DeploymentVerificationV1", Environment: records.configuration.Environment(), OperationID: o.ApplyOperationID, CheckedAt: c.clock().UTC()}
	// drStage is the DR copy step in progress, named in a refusal.
	drStage := "DR copy"
	ops := drTransferOperations{
		now:   func() time.Time { return c.clock().UTC() },
		stage: func(name string) { drStage = name },
		read: func(t drTransferReadTarget) (json.RawMessage, error) {
			t.Account, t.Project, t.ProjectNumber = scope.Account, scope.Project, common.projectNumber
			out, err := c.readDRTransfer(ctx, request(4<<20), t)
			if err != nil {
				return nil, verifyRefusal(drStage + " read")
			}
			return parseDRTransferRead(out, t)
		},
	}
	if v.DRCopy, err = checkDRCopy(ops, settings, records.dr); err != nil {
		return v, verifyRefusal(drStage + " read")
	}
	published := monitoringPublishedTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber, VM: records.monitoring.VM}
	raw, err := c.readMonitoringPublished(ctx, request(256<<10), published)
	if err != nil {
		return v, verifyRefusal("heartbeat read")
	}
	seen, err := parseMonitoringPublished(raw, published)
	if err != nil {
		return v, verifyRefusal("heartbeat response")
	}
	v.Heartbeat = heartbeatCheck(seen.heartbeat, records.completedAt, c.clock().UTC())
	policies := monitoringPoliciesTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: common.projectNumber, Environment: records.configuration.Environment()}
	raw, err = c.readMonitoringPolicies(ctx, request(2<<20), policies)
	if err != nil {
		return v, verifyRefusal("alert policies read")
	}
	listed, err := parseManagedPolicies(raw, policies)
	if err != nil {
		return v, verifyRefusal("alert policies response")
	}
	v.Alerts = alertPoliciesCheck(records.monitoring.Policies, listed)
	v.Firewalls = VerifyCheck{State: "verified", Detail: "both firewall rules apply created are present and unchanged"}
	base := teardownTarget{Account: scope.Account, Project: scope.Project}
	for _, firewall := range resources.firewalls {
		target, err := teardownReadTarget(base, firewall.resource)
		if err != nil {
			return v, verifyRefusal("firewall target")
		}
		observed, err := c.readTeardownFirewall(ctx, target)
		if err != nil {
			return v, verifyRefusal("firewall read")
		}
		if check := firewallCheck(firewall, observed); check.State != "verified" {
			v.Firewalls = check
			break
		}
	}
	v.BackupTags = VerifyCheck{State: "verified", Detail: "the backup and DR buckets keep the tag bindings their deny policies depend on"}
	for _, binding := range resources.tagBindings {
		bucket, ok := verifyBindingBucket(binding)
		if !ok {
			return v, verifyRefusal("backup tag binding target")
		}
		raw, err := c.readTagBindings(ctx, common, bucket, binding.Location)
		if err != nil {
			return v, verifyRefusal("backup tag bindings read")
		}
		var listed []map[string]any
		if decodeNetworkProviderJSON(raw, &listed) != nil {
			return v, verifyRefusal("backup tag bindings response")
		}
		if !slices.ContainsFunc(listed, func(b map[string]any) bool { return b["name"] == binding.Name && b["tagValue"] == binding.ID }) {
			v.BackupTags = VerifyCheck{State: "failed", Detail: "bucket " + bucket + " no longer has its backup tag binding; its deny policy no longer protects it"}
			break
		}
	}
	return v, nil
}

// verifyBindingBucket is the bucket a recorded backup tag binding is on; the
// binding's name is "tagBindings/" + the escaped bucket resource + "/" + the
// tag value.
func verifyBindingBucket(b provision.TeardownResource) (string, bool) {
	escaped, prefixed := strings.CutPrefix(b.Name, "tagBindings/")
	escaped, suffixed := strings.CutSuffix(escaped, "/"+b.ID)
	if !prefixed || !suffixed {
		return "", false
	}
	parent, err := url.PathUnescape(escaped)
	if err != nil {
		return "", false
	}
	bucket, ok := strings.CutPrefix(parent, "//storage.googleapis.com/projects/_/buckets/")
	return bucket, ok && storageBucketNamePattern.MatchString(bucket)
}

// firewallRule is what a firewall rule admits: the fields compared between
// the rule apply created and the rule now in place, with lists in order.
type firewallRule struct {
	Network               string          `json:"network"`
	Direction             string          `json:"direction"`
	Priority              int             `json:"priority"`
	Disabled              bool            `json:"disabled"`
	SourceRanges          []string        `json:"sourceRanges"`
	SourceTags            []string        `json:"sourceTags"`
	SourceServiceAccounts []string        `json:"sourceServiceAccounts"`
	TargetTags            []string        `json:"targetTags"`
	TargetServiceAccounts []string        `json:"targetServiceAccounts"`
	Allowed               []firewallPorts `json:"allowed"`
	Denied                []firewallPorts `json:"denied"`
	LogConfig             struct {
		Enable bool `json:"enable"`
	} `json:"logConfig"`
}

type firewallPorts struct {
	Protocol string   `json:"IPProtocol"`
	Ports    []string `json:"ports"`
}

func parseFirewallRule(raw []byte) (string, bool) {
	var r firewallRule
	if json.Unmarshal(raw, &r) != nil {
		return "", false
	}
	for _, list := range []*[]string{&r.SourceRanges, &r.SourceTags, &r.SourceServiceAccounts, &r.TargetTags, &r.TargetServiceAccounts} {
		if len(*list) == 0 {
			*list = nil
		}
		slices.Sort(*list)
	}
	for _, rules := range []*[]firewallPorts{&r.Allowed, &r.Denied} {
		if len(*rules) == 0 {
			*rules = nil
		}
		for i := range *rules {
			if len((*rules)[i].Ports) == 0 {
				(*rules)[i].Ports = nil
			}
			slices.Sort((*rules)[i].Ports)
		}
	}
	out, err := json.Marshal(r)
	return string(out), err == nil
}

// firewallCheck requires the recorded rule, by identity, admitting exactly
// what it admitted when apply created it.
func firewallCheck(f verifyFirewall, observed teardownObservation) VerifyCheck {
	if !observed.Exists {
		return VerifyCheck{State: "failed", Detail: "firewall rule " + f.resource.Name + " is missing"}
	}
	if _, err := teardownIdentify(f.resource, observed); err != nil {
		return VerifyCheck{State: "failed", Detail: "firewall rule " + f.resource.Name + " was replaced by another rule"}
	}
	created, okCreated := parseFirewallRule(f.created)
	current, okCurrent := parseFirewallRule(observed.Resource)
	if !okCreated || !okCurrent || created != current {
		return VerifyCheck{State: "failed", Detail: "firewall rule " + f.resource.Name + " differs from the rule apply created"}
	}
	return VerifyCheck{State: "verified", Detail: "both firewall rules apply created are present and unchanged"}
}

// heartbeatCheck accepts a heartbeat that is recent and not from the future.
// Before the first one arrives, a deployment completed less than the
// freshness bound ago is pending.
func heartbeatCheck(last, completed, now time.Time) VerifyCheck {
	switch {
	case !last.IsZero() && last.After(now.Add(time.Minute)):
		return VerifyCheck{State: "failed", Detail: "the newest heartbeat is in the future"}
	case !last.IsZero() && now.Sub(last) <= monitoringHeartbeatFresh:
		return VerifyCheck{State: "verified", Detail: "the host's newest heartbeat is from " + last.UTC().Format(time.RFC3339)}
	case now.Sub(completed) < monitoringHeartbeatFresh:
		return VerifyCheck{State: "pending", Detail: "no recent heartbeat yet; the host publishes one every five minutes"}
	case last.IsZero():
		return VerifyCheck{State: "failed", Detail: "the host has published no heartbeat"}
	}
	return VerifyCheck{State: "failed", Detail: "the newest heartbeat is from " + last.UTC().Format(time.RFC3339)}
}

// alertPoliciesCheck requires exactly the recorded managed policies, each
// enabled.
func alertPoliciesCheck(recorded []string, listed []map[string]any) VerifyCheck {
	var names []string
	for _, p := range listed {
		name, _ := p["name"].(string)
		if enabled, ok := p["enabled"].(bool); ok && !enabled {
			return VerifyCheck{State: "failed", Detail: "alert policy " + name + " is disabled"}
		}
		names = append(names, name)
	}
	want := append([]string(nil), recorded...)
	slices.Sort(names)
	slices.Sort(want)
	if len(want) == 0 || !slices.Equal(names, want) {
		return VerifyCheck{State: "failed", Detail: "the managed alert policies differ from the ones apply installed"}
	}
	return VerifyCheck{State: "verified", Detail: "every installed alert policy is present and enabled"}
}
