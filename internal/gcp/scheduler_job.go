// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const (
	schemaSchedulerDescribe = "gcloud-560/scheduler-jobs-describe-v1"
	schemaSchedulerCreate   = "gcloud-560/scheduler-jobs-create-http-v1"
	// WipeScheduleUTC is the only schedule the nightly wipe may use (T7).
	WipeScheduleUTC        = "0 20 * * *"
	schedulerTimeZone      = "UTC"
	schedulerHTTPMethod    = "POST"
	schedulerFormat        = "json(name,schedule,timeZone,attemptDeadline,state,httpTarget.uri,httpTarget.httpMethod,httpTarget.oauthToken.serviceAccountEmail,httpTarget.oauthToken.scope,retryConfig.retryCount)"
	minSchedulerDeadline   = time.Minute
	maxSchedulerDeadline   = 30 * time.Minute
	schedulerStateEnabled  = "ENABLED"
	schedulerStatePaused   = "PAUSED"
	schedulerStateDisabled = "DISABLED"
)

// SchedulerJobSpec is the complete desired Scheduler job: an OAuth-authenticated
// POST to the exact Cloud Run Jobs v2 `:run` endpoint of the wipe job in the
// same project and region (V-084). OIDC is unrepresentable.
type SchedulerJobSpec struct {
	Name            string
	Region          string
	TargetJob       string
	ServiceAccount  string
	AttemptDeadline time.Duration
}

// SchedulerJobObservation is the typed result of describe or create.
type SchedulerJobObservation struct {
	Name            string
	Region          string
	Project         string
	Schedule        string
	TimeZone        string
	URI             string
	HTTPMethod      string
	OAuthAccount    string
	OAuthScope      string
	AttemptDeadline string
	RetryCount      int64
	State           string
	Matches         bool
}

// TargetURI renders the exact v2 execution endpoint for the desired job.
func (spec SchedulerJobSpec) TargetURI(project string) string {
	return RunJobsV2Endpoint + "projects/" + project + "/locations/" + spec.Region + "/jobs/" + spec.TargetJob + ":run"
}

func (client *RunClient) validateSchedulerSpec(spec SchedulerJobSpec) error {
	if !schedulerJobNamePattern.MatchString(spec.Name) {
		return runError(RunFailureInvalid, "scheduler job name")
	}
	if !runRegionPattern.MatchString(spec.Region) || !runJobNamePattern.MatchString(spec.TargetJob) {
		return runError(RunFailureInvalid, "scheduler target")
	}
	if !serviceAccountPattern.MatchString(spec.ServiceAccount) || !strings.HasSuffix(spec.ServiceAccount, "@"+client.project+".iam.gserviceaccount.com") {
		return runError(RunFailureCrossProject, "scheduler service account")
	}
	if spec.AttemptDeadline < minSchedulerDeadline || spec.AttemptDeadline > maxSchedulerDeadline || spec.AttemptDeadline%time.Second != 0 {
		return runError(RunFailureInvalid, "scheduler attempt deadline")
	}
	return nil
}

func (client *RunClient) prepareScheduler(authorization RunMutationAuthorization, intent bootstrap.StepIntent, resources []bootstrap.DesiredResource, spec SchedulerJobSpec) error {
	if err := client.authorize(authorization, intent, resources, bootstrap.ResourceRunJob, bootstrap.ResourceSchedulerJob); err != nil {
		return err
	}
	if err := client.validateSchedulerSpec(spec); err != nil {
		return err
	}
	job, scheduler := resources[0], resources[1]
	if job.Name != spec.TargetJob || job.Location != spec.Region || scheduler.Name != spec.Name || scheduler.Location != spec.Region ||
		scheduler.ParentProviderID != job.ProviderID {
		return runError(RunFailureUnauthorized, "scheduler identity does not match the desired resources")
	}
	return nil
}

// DescribeSchedulerJob reads the current Scheduler job. It takes both T7
// desired resources because the target job is part of the scheduler identity.
func (client *RunClient) DescribeSchedulerJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resources []bootstrap.DesiredResource, spec SchedulerJobSpec) (SchedulerJobObservation, error) {
	if err := client.prepareScheduler(authorization, intent, resources, spec); err != nil {
		return SchedulerJobObservation{}, err
	}
	data, err := client.run(ctx, schemaSchedulerDescribe, client.arguments(schedulerFormat, "scheduler", "jobs", "describe", spec.Name, "--location="+spec.Region))
	if err != nil {
		return SchedulerJobObservation{}, err
	}
	return client.parseScheduler(data, spec, schemaSchedulerDescribe)
}

// CreateSchedulerJob creates the nightly trigger with OAuth to the exact Run
// Jobs v2 endpoint and verifies the observed job. Update is intentionally not
// exposed: a drifted scheduler is reported for explicit compensation.
func (client *RunClient) CreateSchedulerJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resources []bootstrap.DesiredResource, spec SchedulerJobSpec) (SchedulerJobObservation, error) {
	if err := client.prepareScheduler(authorization, intent, resources, spec); err != nil {
		return SchedulerJobObservation{}, err
	}
	data, err := client.run(ctx, schemaSchedulerCreate, client.arguments(schedulerFormat, schedulerCreateArguments(client.project, spec)...))
	if err != nil {
		if runErr, ok := err.(*RunError); ok && runErr.kind == RunFailureAbsent {
			return SchedulerJobObservation{}, runError(RunFailureProcess, schemaSchedulerCreate)
		}
		return SchedulerJobObservation{}, err
	}
	observed, err := client.parseScheduler(data, spec, schemaSchedulerCreate)
	if err != nil {
		return SchedulerJobObservation{}, err
	}
	if !observed.Matches || observed.State != schedulerStateEnabled {
		return observed, runError(RunFailureVerification, schemaSchedulerCreate)
	}
	return observed, nil
}

func schedulerCreateArguments(project string, spec SchedulerJobSpec) []string {
	return []string{
		"scheduler", "jobs", "create", "http", spec.Name,
		"--location=" + spec.Region,
		"--schedule=" + WipeScheduleUTC,
		"--time-zone=" + schedulerTimeZone,
		"--attempt-deadline=" + strconv.FormatInt(int64(spec.AttemptDeadline/time.Second), 10) + "s",
		"--max-retry-attempts=0",
		"--uri=" + spec.TargetURI(project),
		"--http-method=post",
		"--oauth-service-account-email=" + spec.ServiceAccount,
		"--oauth-token-scope=" + CloudPlatformOAuthScope,
	}
}

type schedulerJobDescribeWire struct {
	Name            string `json:"name"`
	Schedule        string `json:"schedule"`
	TimeZone        string `json:"timeZone"`
	AttemptDeadline string `json:"attemptDeadline"`
	State           string `json:"state"`
	HTTPTarget      struct {
		URI        string `json:"uri"`
		HTTPMethod string `json:"httpMethod"`
		OAuthToken struct {
			ServiceAccountEmail string `json:"serviceAccountEmail"`
			Scope               string `json:"scope"`
		} `json:"oauthToken"`
	} `json:"httpTarget"`
	RetryConfig struct {
		RetryCount int64 `json:"retryCount"`
	} `json:"retryConfig"`
}

func (client *RunClient) parseScheduler(data []byte, spec SchedulerJobSpec, source string) (SchedulerJobObservation, error) {
	var wire schedulerJobDescribeWire
	if err := decodeProviderJSON(data, &wire, false); err != nil {
		return SchedulerJobObservation{}, runError(RunFailureSchema, source)
	}
	fullName := "projects/" + client.project + "/locations/" + spec.Region + "/jobs/" + spec.Name
	if wire.Name != fullName {
		return SchedulerJobObservation{}, runError(RunFailureSchema, source)
	}
	switch wire.State {
	case schedulerStateEnabled, schedulerStatePaused, schedulerStateDisabled:
	default:
		return SchedulerJobObservation{}, runError(RunFailureSchema, source)
	}
	observed := SchedulerJobObservation{
		Name: spec.Name, Region: spec.Region, Project: client.project, Schedule: wire.Schedule, TimeZone: wire.TimeZone,
		URI: wire.HTTPTarget.URI, HTTPMethod: wire.HTTPTarget.HTTPMethod, OAuthAccount: wire.HTTPTarget.OAuthToken.ServiceAccountEmail,
		OAuthScope: wire.HTTPTarget.OAuthToken.Scope, AttemptDeadline: wire.AttemptDeadline, RetryCount: wire.RetryConfig.RetryCount, State: wire.State,
	}
	wantDeadline := strconv.FormatInt(int64(spec.AttemptDeadline/time.Second), 10) + "s"
	observed.Matches = observed.Schedule == WipeScheduleUTC && observed.TimeZone == schedulerTimeZone &&
		observed.URI == spec.TargetURI(client.project) && observed.HTTPMethod == schedulerHTTPMethod &&
		observed.OAuthAccount == spec.ServiceAccount && observed.OAuthScope == CloudPlatformOAuthScope &&
		observed.AttemptDeadline == wantDeadline && observed.RetryCount == 0
	return observed, nil
}
