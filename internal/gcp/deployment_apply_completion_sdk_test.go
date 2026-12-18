// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Opt-in provider state for the public apply success fixture. Readbacks come
// from the actual mutation bodies; no completed controller capability is injected.
type deploymentCompletionSDKState struct {
	Account, Project, ProjectNumber, Environment string
	Descriptors                                  []metricDescriptorProjection
	Channels, Policies                           []map[string]any
	Delegation                                   json.RawMessage `json:",omitempty"`
	Job                                          json.RawMessage `json:",omitempty"`
	ApplicationFirewall                          map[string]any
}

func completionSDKReply(t *testing.T, s *storageFactorySDKState, program string, payload []byte, persist func()) (any, bool) {
	t.Helper()
	if s.Completion == nil {
		return nil, false
	}
	c := s.Completion
	switch program {
	case sdkMonitoringPublishedProgram, sdkMonitoringChannelsProgram, sdkMonitoringPoliciesProgram, monitoringInsertProgram, sdkStorageTransferReadProgram, storageTransferWriteProgram, firewallInsertProgram:
	default:
		return nil, false
	}
	var scope struct{ Account, Project, ProjectNumber, Environment string }
	if json.Unmarshal(payload, &scope) != nil || scope.Account != c.Account || scope.Project != c.Project || (scope.ProjectNumber != "" && scope.ProjectNumber != c.ProjectNumber) || (scope.Environment != "" && scope.Environment != c.Environment) {
		t.Fatal("completion request retargeted")
	}
	echo := func(schema, key string, value any) map[string]any {
		var out map[string]any
		if json.Unmarshal(payload, &out) != nil {
			t.Fatal("completion target")
		}
		out["schema"], out[key] = schema, value
		return out
	}
	switch program {
	case sdkMonitoringPublishedProgram:
		var target monitoringPublishedTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() || target.VM != fmt.Sprint(s.Instance["name"])+":"+fmt.Sprint(s.Instance["id"]) {
			t.Fatal("monitoring publication target")
		}
		out := echo("MonitoringPublishedV1", "descriptors", c.Descriptors)
		out["heartbeat"] = nil
		return out, true
	case sdkMonitoringChannelsProgram:
		var target monitoringChannelsTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			t.Fatal("monitoring channels target")
		}
		return echo("MonitoringChannelsV1", "channels", c.Channels), true
	case sdkMonitoringPoliciesProgram:
		var target monitoringPoliciesTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			t.Fatal("monitoring policies target")
		}
		return echo("MonitoringPoliciesV1", "policies", c.Policies), true
	case monitoringInsertProgram:
		var target sdkMonitoringInsertTarget
		var body map[string]any
		if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &body) != nil {
			t.Fatal("monitoring insert target")
		}
		switch target.Kind {
		case "metric-descriptor":
			var descriptor metricDescriptorProjection
			if json.Unmarshal(target.Body, &descriptor) != nil {
				t.Fatal("metric body")
			}
			for _, previous := range c.Descriptors {
				if previous.Type == descriptor.Type {
					t.Fatal("metric replay")
				}
			}
			c.Descriptors = append(c.Descriptors, descriptor)
			// The created descriptor carries its resource name, as the
			// Monitoring API answers.
			body["name"] = "projects/" + target.Project + "/metricDescriptors/" + descriptor.Type
		case "alert-channel":
			body["name"] = fmt.Sprintf("projects/%s/notificationChannels/%d", target.Project, 11001+len(c.Channels))
			c.Channels = append(c.Channels, body)
		case "alert-policy":
			body["name"] = fmt.Sprintf("projects/%s/alertPolicies/%d", target.Project, 12001+len(c.Policies))
			c.Policies = append(c.Policies, body)
		default:
			t.Fatal("monitoring insert kind")
		}
		s.Events = append(s.Events, target.Kind)
		persist()
		return body, true
	case sdkStorageTransferReadProgram:
		var target drTransferReadTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			t.Fatal("DR read target")
		}
		switch target.Kind {
		case "agent":
			return echo("StorageTransferReadV1", "agent", map[string]string{"accountEmail": "project-" + target.ProjectNumber + "@storage-transfer-service.iam.gserviceaccount.com"}), true
		case "identity-policy":
			if target.Name != s.Identities["transfer-identity"].UniqueID {
				t.Fatal("DR identity read")
			}
			policy := c.Delegation
			if policy == nil {
				policy = json.RawMessage(`{"etag":"AQAB","version":1,"bindings":[]}`)
			}
			return echo("StorageTransferReadV1", "policy", policy), true
		case "job":
			if c.Job != nil {
				var job drTransferJob
				if json.Unmarshal(c.Job, &job) != nil || job.Name != target.Name {
					t.Fatal("DR job read")
				}
			}
			return echo("StorageTransferReadV1", "job", c.Job), true
		default:
			t.Fatal("unexpected DR read kind")
		}
	case storageTransferWriteProgram:
		var target drTransferWriteTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			t.Fatal("DR write target")
		}
		var result json.RawMessage
		switch target.Kind {
		case "delegation":
			var body struct{ Policy json.RawMessage }
			if c.Delegation != nil || target.Name != s.Identities["transfer-identity"].UniqueID || json.Unmarshal(target.Body, &body) != nil {
				t.Fatal("DR delegation replay or identity")
			}
			c.Delegation, result = body.Policy, body.Policy
		case "job":
			if c.Job != nil || c.Delegation == nil {
				t.Fatal("DR job replay or ordering")
			}
			// The provider answers with the created job, which adds its
			// creation and modification times to the submitted body.
			var job map[string]any
			if json.Unmarshal(target.Body, &job) != nil {
				t.Fatal("DR job body")
			}
			at := time.Now().UTC().Format(time.RFC3339Nano)
			job["creationTime"], job["lastModificationTime"] = at, at
			created, _ := json.Marshal(job)
			c.Job, result = target.Body, created
		default:
			t.Fatal("unexpected DR write kind")
		}
		s.Events = append(s.Events, "dr-"+target.Kind)
		persist()
		return result, true
	case firewallInsertProgram:
		var target sdkApplicationFirewallTarget
		if json.Unmarshal(payload, &target) != nil || !target.valid() {
			return nil, false
		}
		var body applicationFirewallBody
		if json.Unmarshal(target.Body, &body) != nil || target.NetworkID != fmt.Sprint(s.Network["id"]) || c.ApplicationFirewall != nil || c.Job == nil || !slices.Equal(body.TargetServiceAccounts, []string{s.Identities["host-identity"].Email}) {
			t.Fatal("application firewall target")
		}
		if json.Unmarshal(target.Body, &c.ApplicationFirewall) != nil {
			t.Fatal("application firewall body")
		}
		c.ApplicationFirewall["id"] = "7002"
		c.ApplicationFirewall["network"] = s.Network["selfLink"]
		op := map[string]any{"name": "operation-example-application-firewall", "targetId": "7002", "targetLink": "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/global/firewalls/" + body.Name}
		raw, _ := json.Marshal(c.ApplicationFirewall)
		scriptResponse(t, s.SDK, "compute_firewall-rules_describe_"+body.Name, string(raw), 0)
		scriptResponse(t, s.SDK, "compute_operations_describe_operation-example-application-firewall", `{"name":"operation-example-application-firewall","status":"DONE"}`, 0)
		s.Events = append(s.Events, "application-firewall:7002")
		persist()
		return op, true
	}
	return nil, false
}

func completionReleaseCheck(t *testing.T, s *storageFactorySDKState, r sdkDeploymentLockInsertTarget, record control.LockRecordV2) {
	t.Helper()
	c := s.Completion
	if c == nil || len(c.Descriptors) != len(hostoperation.MetricDescriptors()) || len(c.Channels) == 0 || len(c.Policies) == 0 || c.Job == nil || c.ApplicationFirewall == nil || slices.Contains(s.Events, "provision-release") {
		t.Fatal("premature or repeated provisioning release")
	}
	pinned := objectURL(r.Bucket, r.Object) + "#" + strconv.FormatUint(r.ExpectedGeneration, 10)
	raw, err := os.ReadFile(filepath.Join(s.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(raw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld {
		t.Fatal("provision release without original owner")
	}
	expected, err := control.ReleasedLockRecordV2(held, record.CLIVersion)
	if err != nil || expected.RecordSHA256 != record.RecordSHA256 {
		t.Fatal("foreign provision release")
	}
}

func seedApplyCompletion(t *testing.T, f deploymentApplySDKFixture) {
	t.Helper()
	unlock, err := lockStorageFactoryState(f.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	raw, err := os.ReadFile(f.Path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil || state.Completion != nil {
		t.Fatal("completion provider state", err)
	}
	scope := f.Options.Approval.Scope()
	number := ""
	for _, secret := range state.EscrowSecrets {
		parts := strings.Split(fmt.Sprint(secret["name"]), "/")
		if len(parts) != 4 || !iamUniqueIDPattern.MatchString(parts[1]) || (number != "" && number != parts[1]) {
			t.Fatal("completion project identity")
		}
		number = parts[1]
	}
	if number == "" {
		t.Fatal("completion missing project identity")
	}
	state.Completion = &deploymentCompletionSDKState{Account: scope.Account, Project: scope.Project, ProjectNumber: number, Environment: scope.Environment, Descriptors: []metricDescriptorProjection{}, Channels: []map[string]any{}, Policies: []map[string]any{}}
	raw, err = json.Marshal(state)
	if err != nil || os.WriteFile(f.Path, raw, 0600) != nil {
		t.Fatal("completion state write", err)
	}
}

func TestApplyApprovedDeploymentCompletesThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		result, reached, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f); seedApplyCompletion(t, f) })
		want := []string{"control storage", "environment ownership", "network, router, address and identities", "administrative firewall", "boot and data disks", "private VM", "host resource access", "signed host installation", "data volume", "host runtime", "credential escrow", "protected backup storage", "host metric grant", "controller enrollment", "initialization, protection and activation", "host metrics and alert policies", "independent DR copy", "application firewall", "closure and lock release"}
		if err != nil || !slices.Equal(result.Completed, want) || !slices.Equal(reached, want) || result.Completion == nil || result.Monitoring == nil || result.DRTransfer == nil || result.ApplicationFirewall == nil {
			t.Fatal("public completion", reached, result.Completed, err)
		}
		verifyApplyActivationRecords(t, f)
		verifyApplyCompletion(t, f, result)
	})
}

func verifyApplyCompletion(t *testing.T, f deploymentApplySDKFixture, result DeploymentApplyResult) {
	t.Helper()
	raw, err := os.ReadFile(f.Path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil || state.Completion == nil {
		t.Fatal("completed provider state", err)
	}
	releases := 0
	for _, event := range state.Events {
		if event == "provision-release" {
			releases++
		}
	}
	if releases != 1 || len(state.Completion.Descriptors) != len(hostoperation.MetricDescriptors()) || len(result.Monitoring.Policies) != len(state.Completion.Policies) || result.DRTransfer.JobSHA256 != backupHash(state.Completion.Job) || result.ApplicationFirewall.ID != fmt.Sprint(state.Completion.ApplicationFirewall["id"]) {
		t.Fatal("incomplete provider results", state.Events)
	}
	pinned := objectURL(fmt.Sprint(state.Lock["bucket"]), fmt.Sprint(state.Lock["name"])) + "#" + fmt.Sprint(state.Lock["generation"])
	releasedRaw, err := os.ReadFile(filepath.Join(state.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	released, parseErr := control.ParseLockRecordV2(releasedRaw)
	if err != nil || parseErr != nil || released.State != control.LockStateReleased || released.OperationID != "" || result.Completion.OperationID != f.Options.Approval.Scope().OperationID || released.Project != f.Options.Approval.Scope().Project || released.Environment != f.Options.Approval.Scope().Environment || released.RecordSHA256 != result.Completion.ReleasedSHA256 || strconv.FormatUint(result.Completion.Released.Generation, 10) != fmt.Sprint(state.Lock["generation"]) {
		t.Fatal("original released ownership", err, parseErr)
	}
	journal := &deploymentWriteJournalFiles{directory: f.Options.Directory, prefix: "deployment-storage-admission-" + result.Completion.OperationID}
	terminal, err := os.ReadFile(journal.path("deployment-terminal-result"))
	expected, marshalErr := json.Marshal(result.Completion)
	if err != nil || marshalErr != nil || !bytes.Equal(terminal, expected) {
		t.Fatal("terminal result", err, marshalErr)
	}
	session := &deploymentWriteJournalFiles{directory: f.Options.Directory, prefix: "deployment-host-session-" + result.Completion.OperationID}
	outcome, err := os.ReadFile(session.path("outcome"))
	if err != nil || result.Completion.SessionSHA256 != backupHash(outcome) {
		t.Fatal("terminal session binding", err)
	}
	again, replayErr := f.Client.ApplyApprovedDeployment(context.Background(), f.Options)
	after, err := os.ReadFile(f.Path)
	if replayErr == nil || len(again.Completed) != 0 || err != nil || !bytes.Equal(raw, after) {
		t.Fatal("completed apply replay changed provider", replayErr, err)
	}
}
