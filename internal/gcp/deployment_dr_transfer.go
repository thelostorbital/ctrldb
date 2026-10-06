// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/sha256"
	_ "embed"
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

//go:embed storage_transfer_read.py
var sdkStorageTransferReadProgram string

//go:embed storage_transfer_write.py
var storageTransferWriteProgram string

var errDeploymentDRTransfer = errors.New("independent DR copy incomplete; preserve records and investigate; nothing is retried or replaced")

var (
	drTransferJobName   = regexp.MustCompile(`^transferJobs/ctrldb-[a-z0-9-]{1,90}$`)
	drTransferOperation = regexp.MustCompile(`^transferOperations/[A-Za-z0-9._-]{1,200}$`)
	drTransferPrefix    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,510}/$`)
)

// Waits are read-only. IAM changes can take up to seven minutes to apply,
// and the job's first run starts at creation, so the job is created only
// after the delegation has had that long to propagate.
var (
	drTransferPropagation  = 7 * time.Minute
	drTransferPollInterval = 30 * time.Second
)

const (
	drTransferStartWait = 20 * time.Minute
	drTransferRunWait   = 40 * time.Minute
)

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

// drTransferJob is the exact create body. No startTimeOfDay: the first run
// starts at creation, then every repeatInterval. The source is never deleted;
// sink-only objects become noncurrent versions under the DR lifecycle.
type drTransferJob struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	ProjectID      string `json:"projectId"`
	ServiceAccount string `json:"serviceAccount"`
	Status         string `json:"status"`
	Schedule       struct {
		Start          drTransferDate `json:"scheduleStartDate"`
		RepeatInterval string         `json:"repeatInterval"`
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

// renderDRTransferJob binds the job name to the operation, because Storage
// Transfer keeps a deleted job's name reserved for 30 days.
func renderDRTransferJob(c config.ProvisioningConfiguration, s drTransferSettings, operationID string, start time.Time) ([]byte, string, error) {
	digest := sha256.Sum256([]byte(operationID))
	var job drTransferJob
	job.Name = "transferJobs/ctrldb-" + c.Environment() + "-dr-" + hex.EncodeToString(digest[:6])
	job.Description = "CtrlDB " + c.Environment() + " independent DR mirror"
	job.ProjectID, job.ServiceAccount, job.Status = c.Project(), s.transferEmail, "ENABLED"
	start = start.UTC()
	job.Schedule.Start = drTransferDate{start.Year(), int(start.Month()), start.Day()}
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
	Name   string `json:"name"`
	Size   string `json:"size"`
	CRC32C string `json:"crc32c"`
}

// drCopyMatches requires a nonempty home prefix whose every object exists in
// DR with the same size and checksum. Extra DR objects are allowed: they are
// earlier mirror state retained by versioning, not missing protection.
func drCopyMatches(home, dr []drTransferObject) bool {
	if len(home) == 0 {
		return false
	}
	copied := map[string]drTransferObject{}
	for _, o := range dr {
		copied[o.Name] = o
	}
	for _, o := range home {
		if c, ok := copied[o.Name]; !ok || c != o {
			return false
		}
	}
	return true
}

// DeploymentDRTransfer records the verified mirror. Policy and job presence
// are not the proof; the matched first run is.
type DeploymentDRTransfer struct {
	Schema       string `json:"schema"`
	Job          string `json:"job"`
	Operation    string `json:"operation"`
	Agent        string `json:"agent"`
	Objects      int    `json:"objects"`
	JobSHA256    string `json:"jobSHA256"`
	CopyVerified bool   `json:"copyVerified"`
}

// drTransferOperations are the reads, waits and single admitted mutation the
// core uses; the gated caller binds them to the original lock and journal.
type drTransferOperations struct {
	now    func() time.Time
	wait   func(context.Context, time.Duration) error
	stage  func(string)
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
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != g.guard.ProjectNumber {
		return result, errDeploymentDRTransfer
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return result, err
	}
	for _, permission := range []string{"storagetransfer.jobs.create", "storagetransfer.jobs.get", "storagetransfer.operations.get", "storagetransfer.projects.getServiceAccount", "iam.serviceAccounts.getIamPolicy", "iam.serviceAccounts.setIamPolicy", "iam.serviceAccounts.actAs", "storage.objects.list"} {
		probe := backupAccessProbe{Probe: IAMProbe{StepID: "dr-transfer", Principal: scope.Account, Permission: permission, FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted}
		if _, err := reader.readDecision(ctx, probe); err != nil {
			return result, err
		}
	}
	ops := drTransferOperations{
		now:   func() time.Time { return c.clock().UTC() },
		wait:  waitMonitoring,
		stage: func(stage string) { p.stage = stage },
		read: func(t drTransferReadTarget) (json.RawMessage, error) {
			t.Account, t.Project, t.ProjectNumber = scope.Account, scope.Project, common.projectNumber
			request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 4 << 20, StderrLimitBytes: readStderrLimit}
			out, err := c.boundary.runSDKStorageTransferRead(ctx, request, p.owner.store.runtime, t)
			if err != nil || out.Stderr.String() != "" {
				return nil, errDeploymentDRTransfer
			}
			return parseDRTransferRead(out.Stdout, t)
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
			raw, err := c.boundary.mutateStorageTransfer(ctx, p.owner.store.runtime, target)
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
	if g.journal.write("dr-transfer-verified", result) != nil || !p.current(ctx) {
		return result, errDeploymentDRTransfer
	}
	p.phase = "dr-transfer-verified"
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
// Storage Transfer agent, creates the hourly job and proves its first run.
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
	jobBody, jobName, err := renderDRTransferJob(c, s, operationID, ops.now())
	if err != nil {
		return result, err
	}
	if existing, err := ops.read(drTransferReadTarget{Kind: "job", Name: jobName}); err != nil || string(existing) != "null" {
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
	ops.stage("DR copy delegation readback and propagation")
	if raw, err = ops.read(drTransferReadTarget{Kind: "identity-policy", Name: transferID}); err != nil || !matchesDelegation(raw) {
		return result, errDeploymentDRTransfer
	}
	if err := ops.wait(ctx, drTransferPropagation); err != nil {
		return result, errDeploymentDRTransfer
	}
	if raw, err = ops.read(drTransferReadTarget{Kind: "identity-policy", Name: transferID}); err != nil || !matchesDelegation(raw) {
		return result, errDeploymentDRTransfer
	}
	raw, err = ops.mutate("job", "dr-transfer-job", "", jobBody)
	if err != nil {
		return result, err
	}
	var want, got any
	if json.Unmarshal(jobBody, &want) != nil || json.Unmarshal(raw, &got) != nil || !jsonContains(want, got) {
		return result, errDeploymentDRTransfer
	}
	ops.stage("DR copy first run")
	deadline := ops.now().Add(drTransferStartWait)
	var operation string
	for {
		raw, err := ops.read(drTransferReadTarget{Kind: "job", Name: jobName})
		var job struct {
			Status, LatestOperationName string
		}
		if err != nil || json.Unmarshal(raw, &got) != nil || !jsonContains(want, got) || json.Unmarshal(raw, &job) != nil || job.Status != "ENABLED" {
			return result, errDeploymentDRTransfer
		}
		if job.LatestOperationName != "" {
			if !drTransferOperation.MatchString(job.LatestOperationName) {
				return result, errDeploymentDRTransfer
			}
			operation = job.LatestOperationName
			break
		}
		if !ops.now().Add(drTransferPollInterval).Before(deadline) {
			return result, errDeploymentDRTransfer
		}
		if err := ops.wait(ctx, drTransferPollInterval); err != nil {
			return result, errDeploymentDRTransfer
		}
	}
	deadline = ops.now().Add(drTransferRunWait)
	for {
		raw, err := ops.read(drTransferReadTarget{Kind: "operation", Name: operation})
		var op struct {
			Name     string          `json:"name"`
			Done     bool            `json:"done"`
			Error    json.RawMessage `json:"error"`
			Metadata struct {
				Status          string `json:"status"`
				TransferJobName string `json:"transferJobName"`
				Counters        struct {
					Failed string `json:"objectsFromSourceFailed"`
				} `json:"counters"`
			} `json:"metadata"`
		}
		if err != nil || json.Unmarshal(raw, &op) != nil || op.Name != operation || op.Metadata.TransferJobName != jobName || op.Error != nil {
			return result, errDeploymentDRTransfer
		}
		if op.Done {
			if op.Metadata.Status != "SUCCESS" || (op.Metadata.Counters.Failed != "" && op.Metadata.Counters.Failed != "0") {
				return result, errDeploymentDRTransfer
			}
			break
		}
		if !ops.now().Add(drTransferPollInterval).Before(deadline) {
			return result, errDeploymentDRTransfer
		}
		if err := ops.wait(ctx, drTransferPollInterval); err != nil {
			return result, errDeploymentDRTransfer
		}
	}
	ops.stage("DR copy object comparison")
	var home, dr []drTransferObject
	raw, err = ops.read(drTransferReadTarget{Kind: "objects", Name: s.home, Prefix: s.prefix})
	if err != nil || json.Unmarshal(raw, &home) != nil {
		return result, errDeploymentDRTransfer
	}
	raw, err = ops.read(drTransferReadTarget{Kind: "objects", Name: s.dr, Prefix: s.prefix})
	if err != nil || json.Unmarshal(raw, &dr) != nil || !drCopyMatches(home, dr) {
		return result, errDeploymentDRTransfer
	}
	return DeploymentDRTransfer{Schema: "DeploymentDRTransferV1", Job: jobName, Operation: operation, Agent: wantAgent, Objects: len(home), JobSHA256: backupHash(jobBody), CopyVerified: true}, nil
}
