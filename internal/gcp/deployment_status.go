// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

// DeploymentStatus combines current VM-bound telemetry with the completed
// operation's follow-up checks. It is informational and grants no authority.
type DeploymentStatus struct {
	Schema         string                 `json:"schema"`
	Environment    string                 `json:"environment"`
	Project        string                 `json:"project"`
	ProjectNumber  string                 `json:"projectNumber"`
	OperationID    string                 `json:"operationId"`
	Instance       string                 `json:"instance"`
	InstanceID     string                 `json:"instanceId"`
	Zone           string                 `json:"zone"`
	ObservedAt     time.Time              `json:"observedAt"`
	ValidUntil     time.Time              `json:"validUntil"`
	Checks         []StatusCheck          `json:"checks"`
	Followup       DeploymentVerification `json:"followup"`
	ProtectionGaps []string               `json:"protectionGaps"`
}

// FreshAt checks the report scope, closed result states and observation window.
func (s DeploymentStatus) FreshAt(now time.Time) bool {
	if s.Schema != "DeploymentStatusV1" || !monitoringEnvironment.MatchString(s.Environment) || !runProjectPattern.MatchString(s.Project) || !teardownDecimalID.MatchString(s.ProjectNumber) || !storageOperationIDPattern.MatchString(s.OperationID) || !networkNamePattern.MatchString(s.Instance) || !validNetworkID(s.InstanceID) || !hostDiskZonePattern.MatchString(s.Zone) || s.ObservedAt.IsZero() || now.Before(s.ObservedAt) || !now.Before(s.ValidUntil) || s.ValidUntil.Sub(s.ObservedAt) > observation.MaxEvidenceLifetime || len(s.Checks) != 15 || s.Followup.Schema != "DeploymentVerificationV1" || s.Followup.OperationID != s.OperationID || s.Followup.Environment != s.Environment || s.Followup.CheckedAt.IsZero() || s.Followup.CheckedAt.After(s.ObservedAt) || s.ObservedAt.Sub(s.Followup.CheckedAt) > observation.MaxEvidenceLifetime {
		return false
	}
	expected := map[string]bool{"vm": true}
	for _, check := range statusHealthChecks(statusMetrics{}, now) {
		expected[check.Name] = true
	}
	seen := map[string]bool{}
	for _, check := range s.Checks {
		if !expected[check.Name] || seen[check.Name] || !slices.Contains([]string{"healthy", "warning", "failed", "unknown"}, check.State) {
			return false
		}
		if check.ObservedAt != nil && (check.ObservedAt.IsZero() || check.ObservedAt.After(s.ObservedAt)) {
			return false
		}
		if check.Value != nil && (math.IsNaN(*check.Value) || math.IsInf(*check.Value, 0)) {
			return false
		}
		if check.State != "unknown" && (check.ObservedAt == nil || (check.Name != "vm" && check.Value == nil)) {
			return false
		}
		if check.State == "healthy" || check.State == "warning" {
			limit := monitoringHeartbeatFresh
			if check.Name == "scheduled-backup-result" {
				limit = 30 * time.Hour
			}
			if s.ObservedAt.Sub(*check.ObservedAt) > limit {
				return false
			}
		}
		seen[check.Name] = true
	}
	for _, state := range []string{s.Followup.DRCopy.State, s.Followup.Heartbeat.State, s.Followup.Alerts.State} {
		if !slices.Contains([]string{"verified", "pending", "failed"}, state) {
			return false
		}
	}
	return true
}

// Failed reports an observed failure, independent of other unknown checks.
func (s DeploymentStatus) Failed() bool {
	if s.Followup.Failed() {
		return true
	}
	for _, check := range s.Checks {
		if check.State == "failed" {
			return true
		}
	}
	return false
}

// Healthy requires every implemented check to have current positive evidence.
func (s DeploymentStatus) Healthy() bool {
	if len(s.Checks) != 15 || !s.Followup.Verified() || len(s.ProtectionGaps) != 0 {
		return false
	}
	for _, check := range s.Checks {
		if check.State != "healthy" {
			return false
		}
	}
	return true
}

type statusRecords struct {
	verify     verifyRecords
	instance   ComputeIdentity
	completion DeploymentCompletion
	files      map[string][]byte
}

func readStatusRecords(directory control.StateDirectory, operation string, now time.Time) (statusRecords, error) {
	fail := func() (statusRecords, error) { return statusRecords{}, errDeploymentStatus }
	gate := "deployment-storage-admission-" + operation
	r := statusRecords{files: map[string][]byte{}}
	for _, name := range []string{"deployment-approval-" + operation + ".json", gate + ".deployment-terminal-result.json", gate + ".dr-transfer-created.json", gate + ".monitoring-installed.json"} {
		raw, err := directory.ReadRecord(name, control.MaxEnvelopeBytes)
		if err != nil {
			return fail()
		}
		r.files[name] = raw
	}
	var err error
	r.verify, err = readVerifyRecords(directory, operation)
	if err != nil || !bytes.Equal(r.verify.approval.JSON(), r.files["deployment-approval-"+operation+".json"]) {
		return fail()
	}
	if decodeVersionJSON(r.files[gate+".deployment-terminal-result.json"], &r.completion) != nil || decodeVersionJSON(r.files[gate+".dr-transfer-created.json"], &r.verify.dr) != nil || decodeVersionJSON(r.files[gate+".monitoring-installed.json"], &r.verify.monitoring) != nil {
		return fail()
	}
	if r.verify.dr.Schema != "DeploymentDRTransferV2" || !drTransferJobName.MatchString(r.verify.dr.Job) || backupHash(r.verify.dr.JobBody) != r.verify.dr.JobSHA256 || !storageSHA256Pattern.MatchString(r.verify.monitoring.PoliciesSHA256) || len(r.verify.monitoring.Policies) == 0 {
		return fail()
	}
	var job map[string]json.RawMessage
	if decodeVersionJSON(r.verify.dr.JobBody, &job) != nil || len(job) == 0 {
		return fail()
	}
	c := r.completion
	if c.Schema != "DeploymentCompletionV1" || c.OperationID != operation || !storageSHA256Pattern.MatchString(c.ReleasedSHA256) || !storageSHA256Pattern.MatchString(c.SessionSHA256) || c.Released.Generation == 0 || c.Released.Size <= 0 || c.Released.TimeCreated.IsZero() || c.Released.TimeCreated.After(c.CompletedAt) || c.CompletedAt.IsZero() || c.CompletedAt.Before(approvedAt(r.verify.approval)) || c.CompletedAt.After(now) {
		return fail()
	}
	var dependencies struct{ Instance, Dependencies json.RawMessage }
	var instance instanceReadbackWire
	if decodeVersionJSON(c.Dependencies, &dependencies) != nil || decodeVersionJSON(dependencies.Instance, &instance) != nil || !validNetworkID(instance.ID) || instance.Name != r.verify.configuration.Instance() || !computeSelfLinkMatches(instance.Zone, "projects/"+r.verify.configuration.Project()+"/zones/"+r.verify.configuration.Zone()) || r.verify.monitoring.VM != instance.Name+":"+instance.ID {
		return fail()
	}
	created, err := time.Parse(time.RFC3339Nano, instance.CreationTimestamp)
	if err != nil || created.IsZero() || created.After(c.CompletedAt) {
		return fail()
	}
	r.instance = ComputeIdentity{Name: instance.Name, ID: instance.ID, CreatedAt: created}
	if !r.unchanged(directory) {
		return fail()
	}
	return r, nil
}

func (r statusRecords) unchanged(directory control.StateDirectory) bool {
	for name, before := range r.files {
		after, err := directory.ReadRecord(name, control.MaxEnvelopeBytes)
		if err != nil || !bytes.Equal(before, after) {
			return false
		}
	}
	return true
}

func statusVMCheck(vm statusVM, original ComputeIdentity, at time.Time) StatusCheck {
	check := StatusCheck{Name: "vm", State: "failed", Detail: "the original VM is absent", ObservedAt: &at}
	if !vm.Exists {
		return check
	}
	created, err := time.Parse(time.RFC3339Nano, vm.CreatedAt)
	if err != nil || vm.ID != original.ID || vm.Name != original.Name || !created.Equal(original.CreatedAt) {
		check.Detail = "the VM at the recorded name has a different identity"
		return check
	}
	check.Detail = "the original VM is " + vm.State
	if vm.State == "RUNNING" {
		check.State = "healthy"
	}
	return check
}

// StatusDeployment observes the original VM, metrics and protection checks.
// It never acquires a lock, runs a host command, sends an alert or repairs state.
func (c *ReadClient) StatusDeployment(ctx context.Context, options VerifyOptions) (DeploymentStatus, error) {
	fail := func() (DeploymentStatus, error) { return DeploymentStatus{}, errDeploymentStatus }
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, observation.MaxEvidenceLifetime)
	defer cancel()
	started := c.clock().UTC()
	records, err := readStatusRecords(options.Directory, options.ApplyOperationID, started)
	if err != nil {
		return fail()
	}
	scope := records.verify.approval.Scope()
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return fail()
	}
	common, _, err := c.readSDKIdentity(ctx, runtime, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != records.verify.number {
		return fail()
	}
	target := statusMetricsTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: records.verify.number, Instance: records.instance.Name, InstanceID: records.instance.ID, Zone: records.verify.configuration.Zone(), At: c.clock().UTC().Format(time.RFC3339Nano)}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: 3 * time.Minute, StdoutLimitBytes: 256 << 10, StderrLimitBytes: readStderrLimit}
	out, err := c.boundary.runSDKDeploymentStatus(ctx, request, runtime, target)
	if err != nil || out.Stderr.String() != "" {
		return fail()
	}
	metrics, err := parseStatusMetrics(out.Stdout, target)
	if err != nil {
		return fail()
	}
	followup, err := c.VerifyDeployment(ctx, options)
	if err != nil {
		return fail()
	}
	common, _, err = c.readSDKIdentity(ctx, runtime, common)
	now := c.clock().UTC()
	until := started.Add(c.evidenceTTL)
	if err != nil || common.projectNumber != records.verify.number || ctx.Err() != nil || now.Before(started) || !now.Before(until) || !records.unchanged(options.Directory) {
		return fail()
	}
	s := DeploymentStatus{Schema: "DeploymentStatusV1", Environment: scope.Environment, Project: scope.Project, ProjectNumber: records.verify.number, OperationID: options.ApplyOperationID, Instance: records.instance.Name, InstanceID: records.instance.ID, Zone: target.Zone, ObservedAt: now, ValidUntil: until, Followup: followup, ProtectionGaps: append([]string{}, records.verify.monitoring.ProtectionGaps...)}
	metricAt, _ := time.Parse(time.RFC3339Nano, target.At)
	s.Checks = append([]StatusCheck{statusVMCheck(*metrics.VM, records.instance, metricAt)}, statusHealthChecks(metrics, now)...)
	return s, nil
}
