// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

const (
	schemaSchedulerDescribe = "gcloud-560/scheduler-jobs-describe-v1"
	schemaSchedulerCreate   = "gcloud-560/scheduler-jobs-create-http-v1"
	schemaSchedulerList     = "gcloud-560/scheduler-jobs-list-identity-v1"
	// WipeScheduleUTC is the only schedule the nightly wipe may use (T7).
	WipeScheduleUTC         = bootstrap.WipeScheduleUTC
	schedulerTimeZone       = bootstrap.WipeSchedulerTimeZone
	schedulerHTTPMethod     = bootstrap.WipeSchedulerHTTPMethod
	schedulerFormat         = "json(name,schedule,timeZone,attemptDeadline,state,httpTarget.uri,httpTarget.httpMethod,httpTarget.oauthToken.serviceAccountEmail,httpTarget.oauthToken.scope,retryConfig.retryCount)"
	schedulerIdentityFormat = "json(name)"
	schedulerRevisionDomain = "ctrldb.ctrlboard.dev/gcp/scheduler-job-observation/v1"
	minSchedulerDeadline    = time.Minute
	maxSchedulerDeadline    = 30 * time.Minute
	schedulerStateEnabled   = "ENABLED"
	schedulerStatePaused    = "PAUSED"
	schedulerStateDisabled  = "DISABLED"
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

// SchedulerJobSpecFromDesired translates the exact sealed T7 Scheduler
// contract. The fixed renderer below remains the sole source of provider argv.
func SchedulerJobSpecFromDesired(desired bootstrap.HarnessDesiredState) (SchedulerJobSpec, error) {
	if !bootstrap.NightlyWipeContractMatches(desired) {
		return SchedulerJobSpec{}, runError(RunFailureInvalid, "T7 desired state")
	}
	scheduler := desired.NightlyWipe.Scheduler
	return SchedulerJobSpec{
		Name: desired.WipeSchedulerJob, Region: desired.Region, TargetJob: desired.WipeRunJob,
		ServiceAccount:  desired.WipePrincipal,
		AttemptDeadline: time.Duration(scheduler.AttemptDeadlineSeconds) * time.Second,
	}, nil
}

// SchedulerJobObservation is the typed result of describe or create.
type SchedulerJobObservation struct {
	Present         bool
	Name            string
	Region          string
	Project         string
	ProviderID      string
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
	Revision        string
	seal            string
}

// Sealed reports whether this observation was produced unchanged by the
// adapter from strict provider JSON.
func (observed SchedulerJobObservation) Sealed() bool {
	return observed.seal != "" && observed.seal == observed.Revision && observed.Revision == schedulerObservationRevision(observed)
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
	if client == nil || client.boundary == nil && client.googleIdentity == nil {
		return runError(RunFailureInvalid, "client")
	}
	if err := client.authorize(authorization, intent, resources, bootstrap.ResourceRunJob, bootstrap.ResourceSchedulerJob); err != nil {
		return err
	}
	if err := client.validateSchedulerSpec(spec); err != nil {
		return err
	}
	job, scheduler := resources[0], resources[1]
	expectedJobProviderID := "projects/" + client.project + "/regions/" + spec.Region + "/" + string(bootstrap.ResourceRunJob) + "/" + spec.TargetJob
	expectedSchedulerProviderID := "projects/" + client.project + "/locations/" + spec.Region + "/jobs/" + spec.Name
	if job.ID != "test-wipe-job" || job.Name != spec.TargetJob || job.Location != spec.Region || job.ProviderID != expectedJobProviderID || job.ParentProviderID != "" ||
		scheduler.ID != "test-wipe-scheduler" || scheduler.Name != spec.Name || scheduler.Location != spec.Region ||
		scheduler.ProviderID != expectedSchedulerProviderID || scheduler.ParentProviderID != expectedJobProviderID {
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
	return client.observeScheduler(ctx, spec)
}

// ObserveSchedulerForBootstrap is the read-only pre-claim observation surface.
func (client *RunClient) ObserveSchedulerForBootstrap(ctx context.Context, spec SchedulerJobSpec) (SchedulerJobObservation, error) {
	if client == nil || client.boundary == nil && client.googleIdentity == nil || ctx == nil {
		return SchedulerJobObservation{}, runError(RunFailureInvalid, "scheduler observation")
	}
	if err := client.validateSchedulerSpec(spec); err != nil {
		return SchedulerJobObservation{}, err
	}
	return client.observeScheduler(ctx, spec)
}

// CreateSchedulerJob creates the nightly trigger with OAuth to the exact Run
// Jobs v2 endpoint and verifies the observed job. Update is intentionally not
// exposed: a drifted scheduler is reported for explicit compensation.
func (client *RunClient) CreateSchedulerJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resources []bootstrap.DesiredResource, before SchedulerJobObservation, spec SchedulerJobSpec) (SchedulerJobObservation, error) {
	if ctx == nil {
		return SchedulerJobObservation{}, runError(RunFailureInvalid, schemaSchedulerCreate)
	}
	if err := client.prepareScheduler(authorization, intent, resources, spec); err != nil {
		return SchedulerJobObservation{}, err
	}
	stepContext, cancel := context.WithTimeout(ctx, time.Duration(intent.TimeoutSeconds)*time.Second)
	defer cancel()
	if !before.Sealed() || before.Present || before.Name != spec.Name || before.Project != client.project || before.Region != spec.Region {
		return SchedulerJobObservation{}, runError(RunFailureUnsealed, "scheduler observation")
	}
	current, err := client.observeScheduler(stepContext, spec)
	if err != nil {
		return SchedulerJobObservation{}, err
	}
	if current.Revision != before.Revision {
		return current, runError(RunFailureDrift, "scheduler observation")
	}
	if err := client.revalidateAuthorization(authorization); err != nil {
		return SchedulerJobObservation{}, err
	}
	var mutationErr error
	if client.googleIdentity != nil {
		_, mutationErr = client.googleRun(stepContext, schemaSchedulerCreate, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
			return nil, client.googleIdentity.schedulerCreate(ctx, target, spec)
		})
	} else {
		_, mutationErr = client.run(stepContext, schemaSchedulerCreate, client.arguments(schedulerFormat, schedulerCreateArguments(client.project, spec)...))
	}
	observed, err := client.observeScheduler(stepContext, spec)
	if err != nil {
		if mutationErr != nil {
			return SchedulerJobObservation{}, runMutationError(mutationErr, RunFailureProcess, schemaSchedulerCreate, domain.MutationUnknown)
		}
		return SchedulerJobObservation{}, runMutationError(err, RunFailureVerification, schemaSchedulerCreate, domain.MutationOccurred)
	}
	if mutationErr != nil {
		return observed, runMutationError(mutationErr, RunFailureProcess, schemaSchedulerCreate, domain.MutationUnknown)
	}
	if !observed.Present || !observed.Matches || observed.State != schedulerStateEnabled {
		return observed, runMutationError(runError(RunFailureVerification, schemaSchedulerCreate), RunFailureVerification, schemaSchedulerCreate, domain.MutationOccurred)
	}
	return observed, nil
}

func (client *RunClient) observeScheduler(ctx context.Context, spec SchedulerJobSpec) (SchedulerJobObservation, error) {
	fullName := schedulerProviderID(client.project, spec)
	var data []byte
	var err error
	if client.googleIdentity != nil {
		data, err = client.googleRun(ctx, schemaSchedulerList, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
			return client.googleIdentity.schedulerIdentities(ctx, target, spec)
		})
	} else {
		data, err = client.run(ctx, schemaSchedulerList, client.arguments(schedulerIdentityFormat,
			"scheduler", "jobs", "list", "--location="+spec.Region, "--filter=name="+fullName))
	}
	if err != nil {
		return SchedulerJobObservation{}, err
	}
	var identities []struct {
		Name string `json:"name"`
	}
	if decodeNetworkProviderJSON(data, &identities) != nil || len(identities) > 1 {
		return SchedulerJobObservation{}, runError(RunFailureSchema, schemaSchedulerList)
	}
	if len(identities) == 0 {
		return sealSchedulerObservation(SchedulerJobObservation{Name: spec.Name, Region: spec.Region, Project: client.project}), nil
	}
	if identities[0].Name != fullName {
		return SchedulerJobObservation{}, runError(RunFailureSchema, schemaSchedulerList)
	}
	return client.readScheduler(ctx, spec, schemaSchedulerDescribe)
}

func (client *RunClient) readScheduler(ctx context.Context, spec SchedulerJobSpec, source string) (SchedulerJobObservation, error) {
	var data []byte
	var err error
	if client.googleIdentity != nil {
		data, err = client.googleRun(ctx, source, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
			return client.googleIdentity.schedulerDescribe(ctx, target, spec)
		})
	} else {
		data, err = client.run(ctx, source, client.arguments(schedulerFormat, "scheduler", "jobs", "describe", spec.Name, "--location="+spec.Region))
	}
	if err != nil {
		return SchedulerJobObservation{}, err
	}
	return client.parseScheduler(data, spec, source)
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

func schedulerProviderID(project string, spec SchedulerJobSpec) string {
	return "projects/" + project + "/locations/" + spec.Region + "/jobs/" + spec.Name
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
	if err := decodeNetworkProviderJSON(data, &wire); err != nil {
		return SchedulerJobObservation{}, runError(RunFailureSchema, source)
	}
	fullName := schedulerProviderID(client.project, spec)
	if wire.Name != fullName {
		return SchedulerJobObservation{}, runError(RunFailureSchema, source)
	}
	switch wire.State {
	case schedulerStateEnabled, schedulerStatePaused, schedulerStateDisabled:
	default:
		return SchedulerJobObservation{}, runError(RunFailureSchema, source)
	}
	observed := SchedulerJobObservation{
		Present: true, Name: spec.Name, Region: spec.Region, Project: client.project, ProviderID: fullName, Schedule: wire.Schedule, TimeZone: wire.TimeZone,
		URI: wire.HTTPTarget.URI, HTTPMethod: wire.HTTPTarget.HTTPMethod, OAuthAccount: wire.HTTPTarget.OAuthToken.ServiceAccountEmail,
		OAuthScope: wire.HTTPTarget.OAuthToken.Scope, AttemptDeadline: wire.AttemptDeadline, RetryCount: wire.RetryConfig.RetryCount, State: wire.State,
	}
	wantDeadline := strconv.FormatInt(int64(spec.AttemptDeadline/time.Second), 10) + "s"
	observed.Matches = observed.Schedule == WipeScheduleUTC && observed.TimeZone == schedulerTimeZone &&
		observed.URI == spec.TargetURI(client.project) && observed.HTTPMethod == schedulerHTTPMethod &&
		observed.OAuthAccount == spec.ServiceAccount && observed.OAuthScope == CloudPlatformOAuthScope &&
		observed.AttemptDeadline == wantDeadline && observed.RetryCount == 0
	return sealSchedulerObservation(observed), nil
}

func sealSchedulerObservation(observed SchedulerJobObservation) SchedulerJobObservation {
	observed.Revision = schedulerObservationRevision(observed)
	observed.seal = observed.Revision
	return observed
}

func schedulerObservationRevision(observed SchedulerJobObservation) string {
	observed.Revision = ""
	observed.seal = ""
	encoded, err := json.Marshal(struct {
		Domain      string                  `json:"domain"`
		Observation SchedulerJobObservation `json:"observation"`
	}{Domain: schedulerRevisionDomain, Observation: observed})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}
