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
	schemaRunJobDescribe = "gcloud-560/run-jobs-describe-v1"
	schemaRunJobCreate   = "gcloud-560/run-jobs-create-v1"
	schemaRunJobUpdate   = "gcloud-560/run-jobs-update-v1"
	// WipeJobCommand is the fixed entrypoint inside the immutable wipe image.
	WipeJobCommand = "/ctrldb-wipe"
	maxRunJobArgs  = 16
	runJobFormat   = "json(metadata.name,metadata.generation,spec.template.spec.template.spec.containers.image," +
		"spec.template.spec.template.spec.containers.command,spec.template.spec.template.spec.containers.args," +
		"spec.template.spec.template.spec.maxRetries,spec.template.spec.template.spec.serviceAccountName," +
		"spec.template.spec.template.spec.timeoutSeconds,status.observedGeneration)"
)

// RunJobSpec is the complete desired Cloud Run job. ImageDigest must be an
// immutable digest reference; a floating tag is unrepresentable.
type RunJobSpec struct {
	Name           string
	Region         string
	ImageDigest    string
	ServiceAccount string
	Args           []string
	TaskTimeout    time.Duration
	CPU            string
	Memory         string
}

// RunJobObservation is the typed, provider-output-free result of describe,
// create, or update. Generation fields prove reconciliation completed.
type RunJobObservation struct {
	Name               string
	Region             string
	Project            string
	ImageDigest        string
	ServiceAccount     string
	Command            []string
	Args               []string
	MaxRetries         int64
	TaskTimeoutSeconds int64
	Generation         int64
	ObservedGeneration int64
	Matches            bool
}

func (client *RunClient) validateJobSpec(spec RunJobSpec) error {
	if !runJobNamePattern.MatchString(spec.Name) {
		return runError(RunFailureInvalid, "job name violates the Cloud Run constraint")
	}
	if !runRegionPattern.MatchString(spec.Region) {
		return runError(RunFailureInvalid, "job region")
	}
	if !imageDigestPattern.MatchString(spec.ImageDigest) {
		return runError(RunFailureInvalid, "image is not an immutable digest reference")
	}
	if !serviceAccountPattern.MatchString(spec.ServiceAccount) || !strings.HasSuffix(spec.ServiceAccount, "@"+client.project+".iam.gserviceaccount.com") {
		return runError(RunFailureCrossProject, "job service account")
	}
	if len(spec.Args) == 0 || len(spec.Args) > maxRunJobArgs {
		return runError(RunFailureInvalid, "job arguments")
	}
	for _, argument := range spec.Args {
		if !validArgvValue(argument) || strings.ContainsAny(argument, ",^") {
			return runError(RunFailureInvalid, "job arguments")
		}
	}
	if spec.TaskTimeout < time.Minute || spec.TaskTimeout > 10*time.Minute || spec.TaskTimeout%time.Second != 0 {
		return runError(RunFailureInvalid, "job task timeout")
	}
	if spec.CPU != "1" && spec.CPU != "2" {
		return runError(RunFailureInvalid, "job cpu")
	}
	if spec.Memory != "512Mi" && spec.Memory != "1Gi" {
		return runError(RunFailureInvalid, "job memory")
	}
	return nil
}

// DescribeJob reads the current job. An absent job is a typed absent result,
// never a guess; any other process failure is reported as such.
func (client *RunClient) DescribeJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, spec RunJobSpec) (RunJobObservation, error) {
	if err := client.prepareJob(authorization, intent, resource, spec); err != nil {
		return RunJobObservation{}, err
	}
	data, err := client.run(ctx, schemaRunJobDescribe, client.arguments(runJobFormat, "run", "jobs", "describe", spec.Name, "--region="+spec.Region))
	if err != nil {
		return RunJobObservation{}, err
	}
	return client.parseJob(data, spec, schemaRunJobDescribe)
}

// CreateJob creates the job in the foreground without executing it, then
// verifies the observed job equals the desired specification.
func (client *RunClient) CreateJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, spec RunJobSpec) (RunJobObservation, error) {
	return client.writeJob(ctx, authorization, intent, resource, spec, "create", schemaRunJobCreate)
}

// UpdateJob replaces every managed field of an existing job in the foreground
// and verifies the result. It never executes the job.
func (client *RunClient) UpdateJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, spec RunJobSpec) (RunJobObservation, error) {
	return client.writeJob(ctx, authorization, intent, resource, spec, "update", schemaRunJobUpdate)
}

func (client *RunClient) prepareJob(authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, spec RunJobSpec) error {
	if err := client.authorize(authorization, intent, []bootstrap.DesiredResource{resource}, bootstrap.ResourceRunJob); err != nil {
		return err
	}
	if err := client.validateJobSpec(spec); err != nil {
		return err
	}
	if resource.Name != spec.Name || resource.Location != spec.Region {
		return runError(RunFailureUnauthorized, "job identity does not match the desired resource")
	}
	return nil
}

func (client *RunClient) writeJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, spec RunJobSpec, verb, source string) (RunJobObservation, error) {
	if err := client.prepareJob(authorization, intent, resource, spec); err != nil {
		return RunJobObservation{}, err
	}
	data, err := client.run(ctx, source, client.arguments(runJobFormat, jobWriteArguments(verb, spec)...))
	if err != nil {
		if runErr, ok := err.(*RunError); ok && runErr.kind == RunFailureAbsent {
			return RunJobObservation{}, runError(RunFailureProcess, source)
		}
		return RunJobObservation{}, err
	}
	observed, err := client.parseJob(data, spec, source)
	if err != nil {
		return RunJobObservation{}, err
	}
	if !observed.Matches || observed.ObservedGeneration != observed.Generation {
		return observed, runError(RunFailureVerification, source)
	}
	return observed, nil
}

// jobWriteArguments renders the fixed create/update template. The job is
// never executed here: neither --execute-now nor --wait is representable.
func jobWriteArguments(verb string, spec RunJobSpec) []string {
	return []string{
		"run", "jobs", verb, spec.Name,
		"--region=" + spec.Region,
		"--image=" + spec.ImageDigest,
		"--service-account=" + spec.ServiceAccount,
		"--command=" + WipeJobCommand,
		"--args=" + strings.Join(spec.Args, ","),
		"--tasks=1",
		"--parallelism=1",
		"--max-retries=0",
		"--task-timeout=" + strconv.FormatInt(int64(spec.TaskTimeout/time.Second), 10) + "s",
		"--cpu=" + spec.CPU,
		"--memory=" + spec.Memory,
	}
}

type runJobDescribeWire struct {
	Metadata struct {
		Name       string `json:"name"`
		Generation int64  `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Image   string   `json:"image"`
							Command []string `json:"command"`
							Args    []string `json:"args"`
						} `json:"containers"`
						MaxRetries         int64  `json:"maxRetries"`
						ServiceAccountName string `json:"serviceAccountName"`
						TimeoutSeconds     int64  `json:"timeoutSeconds"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
	} `json:"status"`
}

func (client *RunClient) parseJob(data []byte, spec RunJobSpec, source string) (RunJobObservation, error) {
	var wire runJobDescribeWire
	if err := decodeProviderJSON(data, &wire, false); err != nil {
		return RunJobObservation{}, runError(RunFailureSchema, source)
	}
	if wire.Metadata.Name != spec.Name || len(wire.Spec.Template.Spec.Template.Spec.Containers) != 1 {
		return RunJobObservation{}, runError(RunFailureSchema, source)
	}
	container := wire.Spec.Template.Spec.Template.Spec.Containers[0]
	task := wire.Spec.Template.Spec.Template.Spec
	observed := RunJobObservation{
		Name: wire.Metadata.Name, Region: spec.Region, Project: client.project,
		ImageDigest: container.Image, ServiceAccount: task.ServiceAccountName,
		Command: append([]string(nil), container.Command...), Args: append([]string(nil), container.Args...),
		MaxRetries: task.MaxRetries, TaskTimeoutSeconds: task.TimeoutSeconds,
		Generation: wire.Metadata.Generation, ObservedGeneration: wire.Status.ObservedGeneration,
	}
	observed.Matches = observed.ImageDigest == spec.ImageDigest && observed.ServiceAccount == spec.ServiceAccount &&
		equalStrings(observed.Command, []string{WipeJobCommand}) && equalStrings(observed.Args, spec.Args) &&
		observed.MaxRetries == 0 && observed.TaskTimeoutSeconds == int64(spec.TaskTimeout/time.Second)
	if !runSHA256Pattern.MatchString(strings.TrimPrefix(observed.ImageDigest[strings.LastIndex(observed.ImageDigest, "@")+1:], "sha256:")) {
		observed.Matches = false
	}
	return observed, nil
}
