// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const runT8StateSchemaV1 = "ctrldb.ctrlboard.dev/t8-wipe-state/v1"

type runT8Evidence struct {
	stateRevision string
	observedAt    time.Time
	validUntil    time.Time
	job           RunJobObservation
	scheduler     SchedulerJobObservation
	firstRun      cleanup.WipeRecordV1
	harnessState  string
}

type runT8StatePayload struct {
	Schema       string                  `json:"schema"`
	Job          RunJobObservation       `json:"job"`
	Scheduler    SchedulerJobObservation `json:"scheduler"`
	FirstRun     cleanup.WipeRecordV1    `json:"firstRun"`
	HarnessState string                  `json:"harnessState"`
}

// verifyWipeForT8 proves the exact immutable Run job, Scheduler trigger, and
// create-only first-run record. Every expected value comes from the sealed
// plan and current generation-pinned control state.
func (client *RunClient) verifyWipeForT8(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	envelope control.BootstrapEnvelopeV2,
	configuration config.HarnessConfiguration,
	preflight observation.HarnessPreflight,
	store *WipeRuntimeStore,
) (runT8Evidence, error) {
	if client == nil || client.boundary == nil && client.googleIdentity == nil || ctx == nil || store == nil {
		return runT8Evidence{}, runError(RunFailureInvalid, "T8 wipe client")
	}
	execution, err := bindVerifiedClaim(claim, envelope, client.account)
	if err != nil || execution.intent.Kind != bootstrap.IntentIsolationGate || execution.intent.StepID != "t8-isolation-gate" {
		return runT8Evidence{}, runError(RunFailureUnauthorized, "T8 verified claim")
	}
	if client.project != configuration.Project() ||
		!bootstrap.HarnessDesiredStateMatches(execution.desired, configuration, client.account) ||
		store.account != client.account || store.project != client.project ||
		store.bucket != configuration.ControlBucket() || store.environment != configuration.Environment() {
		return runT8Evidence{}, runError(RunFailureCrossProject, "T8 wipe target")
	}
	now := client.clock().UTC()
	if !preflight.Exhaustive() || !observation.IsSupportedGcloudVersion(preflight.GcloudVersion()) ||
		preflight.Account() != client.account || preflight.Project() != client.project ||
		preflight.Region() != configuration.Region() || preflight.Zone() != configuration.Zone() ||
		preflight.Revision() != claim.Record.ObservationRevision ||
		!preflight.ObservedAt().Equal(claim.Record.ObservedAt) || !preflight.ValidUntil().Equal(claim.Record.ObservationValidUntil) ||
		!utcInstant(now) || now.Before(claim.Record.ObservedAt) || !now.Before(execution.validUntil) || !preflight.FreshAt(now) {
		return runT8Evidence{}, runError(RunFailureUnauthorized, "T8 wipe preflight")
	}
	jobSpec, err := RunJobSpecFromDesired(execution.desired)
	if err != nil {
		return runT8Evidence{}, err
	}
	schedulerSpec, err := SchedulerJobSpecFromDesired(execution.desired)
	if err != nil {
		return runT8Evidence{}, err
	}
	stepContext, cancel := context.WithTimeout(ctx, time.Duration(execution.intent.TimeoutSeconds)*time.Second)
	defer cancel()
	job, err := client.ObserveJobForBootstrap(stepContext, jobSpec)
	if err != nil {
		return runT8Evidence{}, err
	}
	if !job.Sealed() || !job.Present || !job.Matches || job.ObservedGeneration != job.Generation {
		return runT8Evidence{}, runError(RunFailureDrift, "T8 wipe job")
	}
	scheduler, err := client.ObserveSchedulerForBootstrap(stepContext, schedulerSpec)
	if err != nil {
		return runT8Evidence{}, err
	}
	if !scheduler.Sealed() || !scheduler.Present || !scheduler.Matches || scheduler.State != schedulerStateEnabled {
		return runT8Evidence{}, runError(RunFailureDrift, "T8 scheduler")
	}
	harness, err := store.LoadHarnessState(stepContext)
	if err != nil {
		return runT8Evidence{}, err
	}
	firstRun, err := store.VerifyFirstRunRecord(stepContext, harness.IntegritySHA256())
	if err != nil {
		return runT8Evidence{}, err
	}
	state := runT8StatePayload{
		Schema: runT8StateSchemaV1, Job: job, Scheduler: scheduler,
		FirstRun: firstRun, HarnessState: harness.IntegritySHA256(),
	}
	verifiedAt := client.clock().UTC()
	validUntil := earliestVerifiedClaimDeadline(preflight.ValidUntil(), execution.validUntil)
	if !utcInstant(verifiedAt) || verifiedAt.Before(now) || !verifiedAt.Before(validUntil) || !preflight.FreshAt(verifiedAt) {
		return runT8Evidence{}, runError(RunFailureUnauthorized, "T8 wipe completion freshness")
	}
	revision, err := iamHashCanonical(state)
	if err != nil {
		return runT8Evidence{}, runError(RunFailureVerification, "T8 wipe revision")
	}
	return runT8Evidence{
		stateRevision: revision, observedAt: now, validUntil: validUntil,
		job: job, scheduler: scheduler, firstRun: firstRun, harnessState: harness.IntegritySHA256(),
	}, nil
}
