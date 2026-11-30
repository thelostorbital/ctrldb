// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

const (
	schemaRunJobExecute        = "gcloud-560/run-jobs-execute-v1"
	runExecutionRevisionDomain = "ctrldb.ctrlboard.dev/gcp/run-execution-observation/v1"
	runExecutionFormat         = "json(metadata.name,metadata.uid,metadata.generation,spec.taskCount,spec.parallelism,status.observedGeneration,status.runningCount,status.succeededCount,status.failedCount,status.cancelledCount,status.retriedCount,status.startTime,status.completionTime,status.conditions.type,status.conditions.status)"
)

// RunExecutionObservation is the sealed terminal result of the explicit T7
// first execution. Free-text provider messages and log URLs never cross the
// adapter boundary.
type RunExecutionObservation struct {
	Name               string
	ProviderID         string
	Generation         int64
	ObservedGeneration int64
	TaskCount          int64
	Parallelism        int64
	RunningCount       int64
	SucceededCount     int64
	FailedCount        int64
	CancelledCount     int64
	RetriedCount       int64
	StartedAt          time.Time
	CompletedAt        time.Time
	Revision           string
	seal               string
}

func (observed RunExecutionObservation) Sealed() bool {
	return observed.seal != "" && observed.seal == observed.Revision && observed.Revision == runExecutionRevision(observed)
}

// ExecuteJobFirstRun is the only direct job-execution surface. It accepts no
// overrides, requires a still-current desired job and empty wipe history,
// waits for terminal success, then independently proves the exact create-only
// run-1 record before returning.
func (client *RunClient) ExecuteJobFirstRun(
	ctx context.Context,
	authorization RunMutationAuthorization,
	intent bootstrap.StepIntent,
	resource bootstrap.DesiredResource,
	before RunJobObservation,
	spec RunJobSpec,
	store *WipeRuntimeStore,
	harnessIntegrity string,
) (RunExecutionObservation, cleanup.WipeRecordV1, error) {
	if ctx == nil || store == nil || !runSHA256Pattern.MatchString(harnessIntegrity) {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, runError(RunFailureInvalid, schemaRunJobExecute)
	}
	if err := client.prepareJob(authorization, intent, resource, spec); err != nil {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, err
	}
	if !before.Sealed() || !before.Present || !before.Matches || before.ObservedGeneration != before.Generation {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, runError(RunFailureUnsealed, "first-run job observation")
	}
	stepContext, cancel := context.WithTimeout(ctx, time.Duration(intent.TimeoutSeconds)*time.Second)
	defer cancel()
	current, err := client.observeJob(stepContext, spec)
	if err != nil {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, err
	}
	if current.Revision != before.Revision {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, runError(RunFailureDrift, "first-run job observation")
	}
	history, err := store.LoadHistory(stepContext)
	if err != nil || history.PriorRuns != 0 || len(history.Outstanding) != 0 {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, runError(RunFailureVerification, "first-run precondition")
	}
	if err := client.revalidateAuthorization(authorization); err != nil {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, err
	}
	var data []byte
	if client.googleIdentity != nil {
		data, err = client.googleRun(stepContext, schemaRunJobExecute, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
			return client.googleIdentity.runJobExecute(ctx, target, spec.Region, spec.Name)
		})
	} else {
		data, err = client.run(stepContext, schemaRunJobExecute, client.arguments(runExecutionFormat,
			"run", "jobs", "execute", spec.Name, "--region="+spec.Region, "--wait"))
	}
	if err != nil {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, runMutationError(err, RunFailureProcess, schemaRunJobExecute, domain.MutationUnknown)
	}
	observed, err := parseRunExecution(data)
	if err != nil {
		return RunExecutionObservation{}, cleanup.WipeRecordV1{}, runMutationError(err, RunFailureSchema, schemaRunJobExecute, domain.MutationOccurred)
	}
	record, err := store.VerifyFirstRunRecord(stepContext, harnessIntegrity)
	if err != nil {
		return observed, cleanup.WipeRecordV1{}, runMutationError(err, RunFailureVerification, "first-run record", domain.MutationOccurred)
	}
	return observed, record, nil
}

type runExecutionWire struct {
	Metadata struct {
		Name       string `json:"name"`
		UID        string `json:"uid"`
		Generation int64  `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		TaskCount   int64 `json:"taskCount"`
		Parallelism int64 `json:"parallelism"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64  `json:"observedGeneration"`
		RunningCount       int64  `json:"runningCount"`
		SucceededCount     int64  `json:"succeededCount"`
		FailedCount        int64  `json:"failedCount"`
		CancelledCount     int64  `json:"cancelledCount"`
		RetriedCount       int64  `json:"retriedCount"`
		StartTime          string `json:"startTime"`
		CompletionTime     string `json:"completionTime"`
		Conditions         []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

func parseRunExecution(data []byte) (RunExecutionObservation, error) {
	var wire runExecutionWire
	if decodeNetworkProviderJSON(data, &wire) != nil || wire.Metadata.Name == "" || !validProviderUID(wire.Metadata.UID) ||
		wire.Metadata.Generation <= 0 || wire.Status.ObservedGeneration != wire.Metadata.Generation || wire.Spec.TaskCount != 1 ||
		wire.Spec.Parallelism != 1 || wire.Status.RunningCount != 0 || wire.Status.SucceededCount != 1 ||
		wire.Status.FailedCount != 0 || wire.Status.CancelledCount != 0 || wire.Status.RetriedCount != 0 {
		return RunExecutionObservation{}, runError(RunFailureVerification, schemaRunJobExecute)
	}
	started, err := time.Parse(time.RFC3339Nano, wire.Status.StartTime)
	if err != nil || started.Location() != time.UTC {
		return RunExecutionObservation{}, runError(RunFailureSchema, schemaRunJobExecute)
	}
	completed, err := time.Parse(time.RFC3339Nano, wire.Status.CompletionTime)
	if err != nil || completed.Location() != time.UTC || completed.Before(started) {
		return RunExecutionObservation{}, runError(RunFailureSchema, schemaRunJobExecute)
	}
	completedCondition := 0
	for _, condition := range wire.Status.Conditions {
		if condition.Type == "" || condition.Status != "True" && condition.Status != "False" && condition.Status != "Unknown" {
			return RunExecutionObservation{}, runError(RunFailureSchema, schemaRunJobExecute)
		}
		if condition.Type == "Completed" {
			completedCondition++
			if condition.Status != "True" {
				return RunExecutionObservation{}, runError(RunFailureVerification, schemaRunJobExecute)
			}
		}
	}
	if completedCondition != 1 {
		return RunExecutionObservation{}, runError(RunFailureVerification, schemaRunJobExecute)
	}
	return sealRunExecution(RunExecutionObservation{
		Name: wire.Metadata.Name, ProviderID: wire.Metadata.UID, Generation: wire.Metadata.Generation,
		ObservedGeneration: wire.Status.ObservedGeneration, TaskCount: wire.Spec.TaskCount, Parallelism: wire.Spec.Parallelism,
		RunningCount: wire.Status.RunningCount, SucceededCount: wire.Status.SucceededCount, FailedCount: wire.Status.FailedCount,
		CancelledCount: wire.Status.CancelledCount, RetriedCount: wire.Status.RetriedCount, StartedAt: started, CompletedAt: completed,
	}), nil
}

func sealRunExecution(observed RunExecutionObservation) RunExecutionObservation {
	observed.Revision = runExecutionRevision(observed)
	observed.seal = observed.Revision
	return observed
}

func runExecutionRevision(observed RunExecutionObservation) string {
	observed.Revision = ""
	observed.seal = ""
	encoded, err := json.Marshal(struct {
		Domain      string                  `json:"domain"`
		Observation RunExecutionObservation `json:"observation"`
	}{Domain: runExecutionRevisionDomain, Observation: observed})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}
