// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

var errDeploymentDRTransfer = errors.New("independent DR copy incomplete; preserve records and investigate; nothing is retried or replaced")

var (
	drTransferJobName   = regexp.MustCompile(`^transferJobs/ctrldb-[a-z0-9-]{1,90}$`)
	drTransferOperation = regexp.MustCompile(`^transferOperations/[A-Za-z0-9._-]{1,200}$`)
	drTransferPrefix    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,510}/$`)
)

// IAM changes can take up to seven minutes to apply. Storage Transfer checks
// the delegated identity when the job is created, not only when it runs (live
// attempt 134: a create sent 6 s after the delegation readback was refused with
// 403), so apply waits that long before its single job creation and schedules
// the first run that long after creation. provision verify later proves the
// first run; a run that has not started within drTransferStartWait, or
// finished within drTransferRunWait after that, is reported failed.
const (
	drTransferPropagation = 7 * time.Minute
	drTransferStartWait   = 20 * time.Minute
	drTransferRunWait     = 40 * time.Minute
)

// drTransferAgentWait is the wait between reading the project's Storage
// Transfer agent and granting it the transfer identity. That read creates the
// agent in a project that never used the service, and IAM may not accept a
// principal that is seconds old. It is a precaution: no live run has shown
// the refusal, but the grant is dispatched once.
var drTransferAgentWait = 90 * time.Second

// drTransferDelegationWait is the wait between the delegation readback and job
// creation; package tests shorten it.
var drTransferDelegationWait = drTransferPropagation

type drTransferReadTarget struct {
	Account       string `json:"account"`
	Project       string `json:"project"`
	ProjectNumber string `json:"projectNumber"`
	Kind          string `json:"kind"`
	Name          string `json:"name,omitempty"`
	Prefix        string `json:"prefix,omitempty"`
}

func (t drTransferReadTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) || !iamUniqueIDPattern.MatchString(t.ProjectNumber) {
		return false
	}
	switch t.Kind {
	case "agent":
		return t.Name == "" && t.Prefix == ""
	case "identity-policy":
		return iamUniqueIDPattern.MatchString(t.Name) && t.Prefix == ""
	case "job":
		return drTransferJobName.MatchString(t.Name) && t.Prefix == ""
	case "operation":
		return drTransferOperation.MatchString(t.Name) && t.Prefix == ""
	case "objects":
		return storageBucketNamePattern.MatchString(t.Name) && drTransferPrefix.MatchString(t.Prefix) && !strings.Contains(t.Prefix, "/../")
	}
	return false
}

type drTransferWriteTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	Kind      string          `json:"kind"`
	Name      string          `json:"name,omitempty"`
	RequestID string          `json:"requestId"`
	Body      json.RawMessage `json:"body"`
}

func (t drTransferWriteTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || len(t.Body) == 0 || len(t.Body) > 16<<10 {
		return false
	}
	switch t.Kind {
	case "delegation":
		var body struct {
			Policy struct {
				Etag     string `json:"etag"`
				Bindings []struct {
					Role      string          `json:"role"`
					Members   []string        `json:"members"`
					Condition json.RawMessage `json:"condition"`
				} `json:"bindings"`
			} `json:"policy"`
		}
		if !iamUniqueIDPattern.MatchString(t.Name) || json.Unmarshal(t.Body, &body) != nil || body.Policy.Etag == "" || len(body.Policy.Bindings) != 1 {
			return false
		}
		b := body.Policy.Bindings[0]
		return b.Role == "roles/iam.serviceAccountTokenCreator" && len(b.Members) == 1 && b.Condition == nil && strings.HasPrefix(b.Members[0], "serviceAccount:project-") && strings.HasSuffix(b.Members[0], "@storage-transfer-service.iam.gserviceaccount.com")
	case "job":
		var body drTransferJob
		return t.Name == "" && json.Unmarshal(t.Body, &body) == nil && drTransferJobName.MatchString(body.Name) && body.Status == "ENABLED" && !body.TransferSpec.Options.DeleteSource
	case "run":
		// One run of the recorded job (VM maintenance DR catch-up); the body
		// names only the job's project.
		want, err := json.Marshal(map[string]string{"projectId": t.Project})
		return drTransferJobName.MatchString(t.Name) && err == nil && bytes.Equal(t.Body, want)
	}
	return false
}

type drTransferGCS struct {
	Bucket string `json:"bucketName"`
	Path   string `json:"path"`
}

type drTransferDate struct {
	Year  int `json:"year"`
	Month int `json:"month"`
	Day   int `json:"day"`
}

type drTransferTimeOfDay struct {
	Hours   int `json:"hours"`
	Minutes int `json:"minutes"`
}

// drTransferJob is the exact create body. The first run starts at the
// scheduled UTC date and time of day, then every repeatInterval. The source is
// never deleted; sink-only objects become noncurrent versions under the DR
// lifecycle.
type drTransferJob struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	ProjectID      string `json:"projectId"`
	ServiceAccount string `json:"serviceAccount"`
	Status         string `json:"status"`
	Schedule       struct {
		Start          drTransferDate      `json:"scheduleStartDate"`
		StartTime      drTransferTimeOfDay `json:"startTimeOfDay"`
		RepeatInterval string              `json:"repeatInterval"`
	} `json:"schedule"`
	TransferSpec struct {
		Source  drTransferGCS `json:"gcsDataSource"`
		Sink    drTransferGCS `json:"gcsDataSink"`
		Options struct {
			Overwrite      string `json:"overwriteWhen"`
			DeleteSource   bool   `json:"deleteObjectsFromSourceAfterTransfer"`
			DeleteSinkOnly bool   `json:"deleteObjectsUniqueInSink"`
		} `json:"transferOptions"`
	} `json:"transferSpec"`
}

type drTransferSettings struct {
	home, dr, prefix, transferEmail string
	interval                        time.Duration
}

// drTransferInterval accepts only whole hours from one to 24: Storage
// Transfer cannot repeat more often than hourly (D-126 hourly copy).
func drTransferInterval(value string) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if err != nil || d < time.Hour || d > 24*time.Hour || d%time.Hour != 0 {
		return 0, errDeploymentDRTransfer
	}
	return d, nil
}

func drTransferConfiguration(c config.ProvisioningConfiguration) (drTransferSettings, error) {
	var w struct {
		Spec struct {
			PBM struct {
				Bucket      string `json:"bucket"`
				Prefix      string `json:"prefix"`
				Replication struct {
					Mode                   string `json:"mode"`
					DRBucket               string `json:"drBucket"`
					TransferServiceAccount string `json:"transferServiceAccount"`
					Schedule               string `json:"schedule"`
				} `json:"replication"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &w) != nil || w.Spec.PBM.Replication.Mode != "transfer-copy" {
		return drTransferSettings{}, errDeploymentDRTransfer
	}
	p := w.Spec.PBM
	interval, err := drTransferInterval(p.Replication.Schedule)
	if err != nil || !storageBucketNamePattern.MatchString(p.Bucket) || !storageBucketNamePattern.MatchString(p.Replication.DRBucket) || p.Bucket == p.Replication.DRBucket || !drTransferPrefix.MatchString(p.Prefix+"/") {
		return drTransferSettings{}, errDeploymentDRTransfer
	}
	for _, part := range strings.Split(p.Prefix, "/") {
		if part == "" || part == "." || part == ".." {
			return drTransferSettings{}, errDeploymentDRTransfer
		}
	}
	return drTransferSettings{p.Bucket, p.Replication.DRBucket, p.Prefix + "/", p.Replication.TransferServiceAccount, interval}, nil
}

// drTransferFirstRun is the first whole UTC minute at least the propagation
// window after the delegation was read back.
func drTransferFirstRun(delegated time.Time) time.Time {
	at := delegated.UTC().Add(drTransferPropagation)
	if t := at.Truncate(time.Minute); t.Before(at) {
		return t.Add(time.Minute)
	}
	return at
}

// renderDRTransferJob binds the job name to the operation, because Storage
// Transfer keeps a deleted job's name reserved for 30 days.
func renderDRTransferJob(c config.ProvisioningConfiguration, s drTransferSettings, operationID string, firstRun time.Time) ([]byte, string, error) {
	digest := sha256.Sum256([]byte(operationID))
	var job drTransferJob
	job.Name = "transferJobs/ctrldb-" + c.Environment() + "-dr-" + hex.EncodeToString(digest[:6])
	job.Description = "CtrlDB " + c.Environment() + " independent DR mirror"
	job.ProjectID, job.ServiceAccount, job.Status = c.Project(), s.transferEmail, "ENABLED"
	start := firstRun.UTC()
	if start.Second() != 0 || start.Nanosecond() != 0 {
		return nil, "", errDeploymentDRTransfer
	}
	job.Schedule.Start = drTransferDate{start.Year(), int(start.Month()), start.Day()}
	job.Schedule.StartTime = drTransferTimeOfDay{start.Hour(), start.Minute()}
	job.Schedule.RepeatInterval = strconv.FormatInt(int64(s.interval/time.Second), 10) + "s"
	job.TransferSpec.Source = drTransferGCS{s.home, s.prefix}
	job.TransferSpec.Sink = drTransferGCS{s.dr, s.prefix}
	job.TransferSpec.Options.Overwrite = "DIFFERENT"
	job.TransferSpec.Options.DeleteSinkOnly = true
	if !drTransferJobName.MatchString(job.Name) {
		return nil, "", errDeploymentDRTransfer
	}
	raw, err := json.Marshal(job)
	return raw, job.Name, err
}

type drTransferObject struct {
	Name    string `json:"name"`
	Size    string `json:"size"`
	CRC32C  string `json:"crc32c"`
	Created string `json:"created"`
}

// drCopyMatches requires a nonempty set of home objects created before the
// run started, each of which exists in DR with the same size and checksum.
// Later home objects belong to the next run. Extra DR objects are allowed:
// they are earlier mirror state retained by versioning, not missing
// protection.
func drCopyMatches(home, dr []drTransferObject, started time.Time) (int, bool) {
	copied := map[string]drTransferObject{}
	for _, o := range dr {
		copied[o.Name] = o
	}
	n := 0
	for _, o := range home {
		created, err := time.Parse(time.RFC3339Nano, o.Created)
		if err != nil {
			return 0, false
		}
		if !created.Before(started) {
			continue
		}
		if c, ok := copied[o.Name]; !ok || c.Size != o.Size || c.CRC32C != o.CRC32C {
			return 0, false
		}
		n++
	}
	return n, n > 0
}

// DeploymentDRTransfer records the created mirror. Policy and job presence
// are not the proof; provision verify proves the matched first run.
type DeploymentDRTransfer struct {
	Schema    string          `json:"schema"`
	Job       string          `json:"job"`
	Agent     string          `json:"agent"`
	JobSHA256 string          `json:"jobSHA256"`
	JobBody   json.RawMessage `json:"jobBody"`
	FirstRun  time.Time       `json:"firstRun"`
}

// DRCopyCheck is one read-only observation of the mirror's first run. State
// is verified, pending or failed; nothing is retried or replaced.
type DRCopyCheck struct {
	State     string `json:"state"`
	Operation string `json:"operation,omitempty"`
	Objects   int    `json:"objects,omitempty"`
	Detail    string `json:"detail"`
}

// drTransferOperations are the reads, waits and single admitted mutation the
// core uses; the gated caller binds them to the original lock and journal.
type drTransferOperations struct {
	now    func() time.Time
	stage  func(string)
	wait   func(time.Duration) error
	read   func(drTransferReadTarget) (json.RawMessage, error)
	mutate func(kind, name, resource string, body []byte) ([]byte, error)
}

// createDRTransfer is the gated stage: once, after alert installation.
func (r *approvedDeploymentPrerequisites) createDRTransfer(ctx context.Context) (result DeploymentDRTransfer, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil {
		return result, errDeploymentDRTransfer
	}
	p := r.provider
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.drStarted || p.phase != "monitoring-installed" || p.escrow == nil {
		return result, errDeploymentDRTransfer
	}
	p.drStarted = true
	defer func() {
		if err != nil {
			p.failed = true
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, p.stage)
		}
	}()
	g := p.owner.storage.gate
	c := p.owner.store.read
	config := p.escrow.configuration
	scope := g.approval.Scope()
	settings, err := drTransferConfiguration(config)
	transfer, known := p.identities["transfer-identity"]
	if err != nil || !known || transfer.Email != settings.transferEmail || !iamUniqueIDPattern.MatchString(transfer.UniqueID) {
		return result, errDeploymentDRTransfer
	}
	p.stage = "DR copy identity and permissions"
	common, err := c.readSDKIdentity(ctx, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != g.guard.ProjectNumber {
		return result, errDeploymentDRTransfer
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return result, err
	}
	var probes []backupAccessProbe
	for _, permission := range []string{"storagetransfer.jobs.create", "storagetransfer.jobs.get", "storagetransfer.operations.get", "storagetransfer.projects.getServiceAccount", "iam.serviceAccounts.getIamPolicy", "iam.serviceAccounts.setIamPolicy", "iam.serviceAccounts.actAs", "storage.objects.list"} {
		probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: "dr-transfer", Principal: scope.Account, Permission: permission, FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted})
	}
	if _, err := reader.readDecisions(ctx, probes); err != nil {
		return result, err
	}
	ops := drTransferOperations{
		now:   func() time.Time { return c.clock().UTC() },
		stage: func(stage string) { p.stage = stage },
		// Waiting sends nothing. p.until bounds only the delegation's admission,
		// which is shorter than the wait (live attempt 135 stopped here when
		// p.current applied it); the lock keeps renewing, so require fresh
		// ownership evidence, and the job's own admission re-observes ownership
		// before its single dispatch.
		wait: func(d time.Duration) error {
			if waitMonitoring(ctx, d) != nil || p.failed {
				return errDeploymentDRTransfer
			}
			evidence, ok := p.owner.binding.Newest()
			if !ok || !evidence.FreshAt(c.clock().UTC()) || ctx.Err() != nil {
				return errDeploymentDRTransfer
			}
			return nil
		},
		read: func(t drTransferReadTarget) (json.RawMessage, error) {
			t.Account, t.Project, t.ProjectNumber = scope.Account, scope.Project, common.projectNumber
			request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 4 << 20, StderrLimitBytes: readStderrLimit}
			out, err := c.readDRTransfer(ctx, request, t)
			if err != nil {
				return nil, errDeploymentDRTransfer
			}
			return parseDRTransferRead(out, t)
		},
		mutate: func(kind, name, resource string, body []byte) ([]byte, error) {
			id, err := newMonitoringRequestID()
			if err != nil {
				return nil, errDeploymentDRTransfer
			}
			target := drTransferWriteTarget{Account: scope.Account, Project: scope.Project, Kind: kind, Name: resource, RequestID: id, Body: body}
			if !target.valid() {
				return nil, errDeploymentDRTransfer
			}
			ownership, err := p.owner.binding.Observe(ctx)
			if err != nil {
				return nil, errDeploymentDRTransfer
			}
			if p.until, err = p.admitResource(ctx, scope, name, id, target, ownership); err != nil {
				return nil, err
			}
			if g.journal.write(name+"-intent", target) != nil || !p.current(ctx) {
				return nil, errDeploymentDRTransfer
			}
			p.stage = name + " single dispatch"
			raw, err := c.mutateDRTransfer(ctx, target)
			if recordErr := g.journal.write(name+"-result", struct {
				Response  json.RawMessage
				Succeeded bool
			}{json.RawMessage(validJSONOrNull(raw)), err == nil}); recordErr != nil || err != nil {
				return nil, errDeploymentDRTransfer
			}
			return raw, nil
		},
	}
	result, err = installDRTransfer(ctx, ops, config, settings, transfer.UniqueID, common.projectNumber, scope.OperationID)
	if err != nil {
		return result, err
	}
	p.drDelegation = "serviceAccount:" + result.Agent
	if g.journal.write("dr-transfer-created", result) != nil || !p.current(ctx) {
		return result, errDeploymentDRTransfer
	}
	p.phase = "dr-transfer-created"
	return result, nil
}

func parseDRTransferRead(raw []byte, t drTransferReadTarget) (json.RawMessage, error) {
	var w map[string]json.RawMessage
	if len(raw) > 4<<20 || json.Unmarshal(raw, &w) != nil {
		return nil, errDeploymentDRTransfer
	}
	var echo drTransferReadTarget
	var schema string
	if json.Unmarshal(raw, &echo) != nil || echo != t || json.Unmarshal(w["schema"], &schema) != nil || schema != "StorageTransferReadV1" {
		return nil, errDeploymentDRTransfer
	}
	key := map[string]string{"agent": "agent", "identity-policy": "policy", "job": "job", "operation": "operation", "objects": "objects"}[t.Kind]
	value, ok := w[key]
	if !ok {
		return nil, errDeploymentDRTransfer
	}
	return value, nil
}

type drTransferPolicy struct {
	Etag     string `json:"etag"`
	Version  int    `json:"version"`
	Bindings []struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	} `json:"bindings"`
}

// installDRTransfer delegates the transfer identity to the project's
// Storage Transfer agent, waits for the delegation to propagate, and creates
// the hourly job once. The first run itself is proved later by checkDRCopy.
func installDRTransfer(ctx context.Context, ops drTransferOperations, c config.ProvisioningConfiguration, s drTransferSettings, transferID, projectNumber, operationID string) (result DeploymentDRTransfer, err error) {
	ops.stage("DR copy agent and initial state")
	agentRaw, err := ops.read(drTransferReadTarget{Kind: "agent"})
	var agent struct {
		Email string `json:"accountEmail"`
	}
	wantAgent := "project-" + projectNumber + "@storage-transfer-service.iam.gserviceaccount.com"
	if err != nil || json.Unmarshal(agentRaw, &agent) != nil || agent.Email != wantAgent {
		return result, errDeploymentDRTransfer
	}
	policyRaw, err := ops.read(drTransferReadTarget{Kind: "identity-policy", Name: transferID})
	var before drTransferPolicy
	if err != nil || json.Unmarshal(policyRaw, &before) != nil || before.Etag == "" || len(before.Bindings) != 0 {
		// Only the reviewed empty identity policy is delegated; anything else
		// was changed outside this apply.
		return result, errDeploymentDRTransfer
	}
	_, jobName, err := renderDRTransferJob(c, s, operationID, drTransferFirstRun(ops.now()))
	if err != nil {
		return result, err
	}
	if existing, err := ops.read(drTransferReadTarget{Kind: "job", Name: jobName}); err != nil || string(existing) != "null" {
		return result, errDeploymentDRTransfer
	}
	ops.stage("DR copy agent propagation")
	if ops.wait(drTransferAgentWait) != nil {
		return result, errDeploymentDRTransfer
	}
	delegation, _ := json.Marshal(map[string]any{"policy": map[string]any{"etag": before.Etag, "bindings": []map[string]any{{"role": "roles/iam.serviceAccountTokenCreator", "members": []string{"serviceAccount:" + wantAgent}}}}})
	raw, err := ops.mutate("delegation", "dr-transfer-delegation", transferID, delegation)
	if err != nil {
		return result, err
	}
	matchesDelegation := func(raw []byte) bool {
		var got drTransferPolicy
		return json.Unmarshal(raw, &got) == nil && len(got.Bindings) == 1 && got.Bindings[0].Role == "roles/iam.serviceAccountTokenCreator" && len(got.Bindings[0].Members) == 1 && got.Bindings[0].Members[0] == "serviceAccount:"+wantAgent
	}
	if !matchesDelegation(raw) {
		return result, errDeploymentDRTransfer
	}
	ops.stage("DR copy delegation readback")
	if raw, err = ops.read(drTransferReadTarget{Kind: "identity-policy", Name: transferID}); err != nil || !matchesDelegation(raw) {
		return result, errDeploymentDRTransfer
	}
	// The propagation window starts at the readback that saw the delegation;
	// job creation itself requires the delegation to be effective.
	ops.stage("DR copy delegation propagation")
	if ops.wait(drTransferDelegationWait) != nil {
		return result, errDeploymentDRTransfer
	}
	firstRun := drTransferFirstRun(ops.now())
	jobBody, _, err := renderDRTransferJob(c, s, operationID, firstRun)
	if err != nil {
		return result, err
	}
	raw, err = ops.mutate("job", "dr-transfer-job", "", jobBody)
	if err != nil {
		return result, err
	}
	var want, got any
	// A schedule already past at creation would move the first run to the
	// next day.
	if json.Unmarshal(jobBody, &want) != nil || json.Unmarshal(raw, &got) != nil || !jsonContains(want, got) || !ops.now().Before(firstRun) {
		return result, errDeploymentDRTransfer
	}
	ops.stage("DR copy job readback")
	raw, err = ops.read(drTransferReadTarget{Kind: "job", Name: jobName})
	var job struct{ Status string }
	if err != nil || json.Unmarshal(raw, &got) != nil || !jsonContains(want, got) || json.Unmarshal(raw, &job) != nil || job.Status != "ENABLED" {
		return result, errDeploymentDRTransfer
	}
	return DeploymentDRTransfer{Schema: "DeploymentDRTransferV2", Job: jobName, Agent: wantAgent, JobSHA256: backupHash(jobBody), JobBody: jobBody, FirstRun: firstRun}, nil
}

// checkDRCopy observes the recorded job's first run once, read-only. Unread
// or inconsistent provider state is an error; an unfinished run within its
// bounds is pending; a failed, late or mismatched run is failed.
func checkDRCopy(ops drTransferOperations, s drTransferSettings, record DeploymentDRTransfer) (DRCopyCheck, error) {
	var want, got any
	if record.Schema != "DeploymentDRTransferV2" || !drTransferJobName.MatchString(record.Job) || backupHash(record.JobBody) != record.JobSHA256 || json.Unmarshal(record.JobBody, &want) != nil {
		return DRCopyCheck{}, errDeploymentDRTransfer
	}
	now := ops.now()
	ops.stage("DR copy job")
	raw, err := ops.read(drTransferReadTarget{Kind: "job", Name: record.Job})
	var job struct {
		Status, LatestOperationName string
	}
	if err != nil || json.Unmarshal(raw, &got) != nil || json.Unmarshal(raw, &job) != nil {
		return DRCopyCheck{}, errDeploymentDRTransfer
	}
	if !jsonContains(want, got) || job.Status != "ENABLED" {
		return DRCopyCheck{State: "failed", Detail: "the DR copy job is missing, changed or not enabled"}, nil
	}
	if job.LatestOperationName == "" {
		if now.Before(record.FirstRun.Add(drTransferStartWait)) {
			return DRCopyCheck{State: "pending", Detail: "first run scheduled for " + record.FirstRun.Format(time.RFC3339)}, nil
		}
		return DRCopyCheck{State: "failed", Detail: "the first run did not start within " + drTransferStartWait.String() + " of its schedule"}, nil
	}
	if !drTransferOperation.MatchString(job.LatestOperationName) {
		return DRCopyCheck{}, errDeploymentDRTransfer
	}
	operation := job.LatestOperationName
	ops.stage("DR copy run")
	raw, err = ops.read(drTransferReadTarget{Kind: "operation", Name: operation})
	var op struct {
		Name     string          `json:"name"`
		Done     bool            `json:"done"`
		Error    json.RawMessage `json:"error"`
		Metadata struct {
			Status          string    `json:"status"`
			TransferJobName string    `json:"transferJobName"`
			StartTime       time.Time `json:"startTime"`
			Counters        struct {
				Failed string `json:"objectsFromSourceFailed"`
			} `json:"counters"`
		} `json:"metadata"`
	}
	if err != nil || json.Unmarshal(raw, &op) != nil || op.Name != operation || op.Metadata.TransferJobName != record.Job || op.Metadata.StartTime.IsZero() {
		return DRCopyCheck{}, errDeploymentDRTransfer
	}
	if op.Error != nil || (op.Done && (op.Metadata.Status != "SUCCESS" || (op.Metadata.Counters.Failed != "" && op.Metadata.Counters.Failed != "0"))) {
		return DRCopyCheck{State: "failed", Operation: operation, Detail: "the run reported " + op.Metadata.Status}, nil
	}
	if !op.Done {
		if now.Before(op.Metadata.StartTime.Add(drTransferRunWait)) {
			return DRCopyCheck{State: "pending", Operation: operation, Detail: "the run started at " + op.Metadata.StartTime.UTC().Format(time.RFC3339)}, nil
		}
		return DRCopyCheck{State: "failed", Operation: operation, Detail: "the run did not finish within " + drTransferRunWait.String()}, nil
	}
	ops.stage("DR copy object comparison")
	var home, dr []drTransferObject
	raw, err = ops.read(drTransferReadTarget{Kind: "objects", Name: s.home, Prefix: s.prefix})
	if err != nil || json.Unmarshal(raw, &home) != nil {
		return DRCopyCheck{}, errDeploymentDRTransfer
	}
	raw, err = ops.read(drTransferReadTarget{Kind: "objects", Name: s.dr, Prefix: s.prefix})
	if err != nil || json.Unmarshal(raw, &dr) != nil {
		return DRCopyCheck{}, errDeploymentDRTransfer
	}
	n, ok := drCopyMatches(home, dr, op.Metadata.StartTime)
	if !ok {
		return DRCopyCheck{State: "failed", Operation: operation, Detail: "a home backup object from before the run is missing or different in DR"}, nil
	}
	return DRCopyCheck{State: "verified", Operation: operation, Objects: n, Detail: "every home backup object from before the run matches in DR"}, nil
}
