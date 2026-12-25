// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var backupTransferName = regexp.MustCompile(`^ctrldb-[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$`)
var backupTransferPrefix = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$`)

// BackupTransferPlan is desired provider input, not creation/activation authority.
// Cloud Scheduler state is output-only: its create request cannot be assumed
// paused. Creation must withhold run permission, pause/verify the schedule, then
// authorize activation only after protection and original-resource checks.
// DISABLED on a transfer job alone is not proof that explicit run is impossible.
type BackupTransferPlan struct {
	job, scheduler, runRole []byte
	binding                 string
}

func (p BackupTransferPlan) JobJSON() []byte       { return bytes.Clone(p.job) }
func (p BackupTransferPlan) SchedulerJSON() []byte { return bytes.Clone(p.scheduler) }

// RunRoleJSON is the least-permission role for the scheduler caller. The IAM
// binding is project-wide: jobs.run can run other transfer jobs in that project.
// It does not confer job creation, update, deletion or service-agent discovery.
// This body is not permission to create a role or modify a project's IAM policy.
func (p BackupTransferPlan) RunRoleJSON() []byte { return bytes.Clone(p.runRole) }

func (p BackupTransferPlan) BindingSHA256() string { return p.binding }

type backupTransferGCS struct {
	Bucket string `json:"bucketName"`
	Path   string `json:"path"`
}
type backupTransferBody struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	Project        string `json:"projectId"`
	ServiceAccount string `json:"serviceAccount"`
	Status         string `json:"status"`
	Spec           struct {
		Source  backupTransferGCS `json:"gcsDataSource"`
		Sink    backupTransferGCS `json:"gcsDataSink"`
		Options struct {
			Overwrite      string `json:"overwriteWhen"`
			DeleteSource   bool   `json:"deleteObjectsFromSourceAfterTransfer"`
			DeleteSinkOnly bool   `json:"deleteObjectsUniqueInSink"`
		} `json:"transferOptions"`
	} `json:"transferSpec"`
}

func backupTransferCron(value string) (string, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration < time.Minute || duration > 24*time.Hour || duration%time.Minute != 0 {
		return "", errBackupDeny
	}
	minutes := int(duration / time.Minute)
	if minutes < 60 && 60%minutes == 0 {
		return "*/" + strconv.Itoa(minutes) + " * * * *", nil
	}
	if minutes == 1440 {
		return "0 0 * * *", nil
	}
	if minutes%60 == 0 && 24%(minutes/60) == 0 {
		return "0 */" + strconv.Itoa(minutes/60) + " * * *", nil
	}
	// Cron cannot faithfully represent irregular elapsed intervals such as 17m.
	return "", errBackupDeny
}

// RenderBackupTransfer preserves the PBM prefix at the destination and never
// deletes from home. DR live-object deletion creates noncurrent versions under
// the separately verified versioning/lifecycle policy; it is not PBM retention.
// Location capability, service-agent delegation, run-role scope, creation,
// interruption handling and cleanup must be verified before any dispatch.
func RenderBackupTransfer(r BackupConfigurationRequest, name string) (BackupTransferPlan, error) {
	if validateBackupConfiguration(r) != nil || !backupTransferName.MatchString(name) {
		return BackupTransferPlan{}, errBackupDeny
	}
	home, err := backupTarget(r.Home)
	if err != nil {
		return BackupTransferPlan{}, err
	}
	dr, err := backupTarget(r.DR)
	if err != nil {
		return BackupTransferPlan{}, err
	}
	var manifest struct {
		Spec struct {
			PBM struct {
				Prefix      string
				Replication struct{ Schedule string }
			}
		}
	}
	if json.Unmarshal(r.Home.Configuration.Manifest().JSON(), &manifest) != nil {
		return BackupTransferPlan{}, errBackupDeny
	}
	prefix := manifest.Spec.PBM.Prefix
	if !backupTransferPrefix.MatchString(prefix) || strings.HasSuffix(prefix, "/") {
		return BackupTransferPlan{}, errBackupDeny
	}
	for _, part := range strings.Split(prefix, "/") {
		if part == "" || part == "." || part == ".." {
			return BackupTransferPlan{}, errBackupDeny
		}
	}
	cron, err := backupTransferCron(manifest.Spec.PBM.Replication.Schedule)
	if err != nil {
		return BackupTransferPlan{}, err
	}
	job := backupTransferBody{Name: "transferJobs/" + name, Description: "CtrlDB " + r.Home.Configuration.Environment() + " backup mirror", Project: r.Home.Configuration.Project(), ServiceAccount: r.DR.Writer.UniqueID, Status: "DISABLED"}
	job.Spec.Source = backupTransferGCS{home.bucket, prefix + "/"}
	job.Spec.Sink = backupTransferGCS{dr.bucket, prefix + "/"}
	job.Spec.Options.Overwrite = "DIFFERENT"
	job.Spec.Options.DeleteSource = false
	job.Spec.Options.DeleteSinkOnly = true
	jobData, err := json.Marshal(job)
	if err != nil {
		return BackupTransferPlan{}, errBackupDeny
	}
	runBody, err := json.Marshal(struct {
		Project string `json:"projectId"`
	}{job.Project})
	if err != nil {
		return BackupTransferPlan{}, errBackupDeny
	}
	// No static authorization header or token is ever rendered. Scheduler mints
	// an OAuth token for the exact keyless transfer identity when authorized.
	scheduler := map[string]any{
		"name":        "projects/" + job.Project + "/locations/" + r.Home.Configuration.Region() + "/jobs/" + name,
		"description": job.Description, "schedule": cron, "timeZone": "utc", "attemptDeadline": "60s",
		"retryConfig": map[string]any{"retryCount": 0, "maxRetryDuration": "0s"},
		"httpTarget":  map[string]any{"uri": "https://storagetransfer.googleapis.com/v1/" + job.Name + ":run", "httpMethod": "POST", "headers": map[string]string{"Content-Type": "application/json"}, "body": base64.StdEncoding.EncodeToString(runBody), "oauthToken": map[string]string{"serviceAccountEmail": r.DR.Writer.Email, "scope": "https://www.googleapis.com/auth/cloud-platform"}},
	}
	schedulerData, err := json.Marshal(scheduler)
	if err != nil {
		return BackupTransferPlan{}, errBackupDeny
	}
	runRoleData, err := json.Marshal(struct {
		Title               string   `json:"title"`
		Description         string   `json:"description"`
		Stage               string   `json:"stage"`
		IncludedPermissions []string `json:"includedPermissions"`
	}{Title: "CtrlDB transfer runner", Description: "Allows running transfer jobs throughout the project; does not create, update or delete jobs.", Stage: "GA", IncludedPermissions: []string{"storagetransfer.jobs.run"}})
	if err != nil {
		return BackupTransferPlan{}, errBackupDeny
	}
	binding, err := json.Marshal(struct{ ManifestSHA256, TransferUniqueID, JobSHA256, SchedulerSHA256, RunRoleSHA256 string }{r.Home.Configuration.Revision(), r.DR.Writer.UniqueID, backupHash(jobData), backupHash(schedulerData), backupHash(runRoleData)})
	if err != nil {
		return BackupTransferPlan{}, errBackupDeny
	}
	return BackupTransferPlan{job: jobData, scheduler: schedulerData, runRole: runRoleData, binding: backupHash(binding)}, nil
}
