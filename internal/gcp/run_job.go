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
	schemaRunJobDescribe = "gcloud-560/run-jobs-describe-v1"
	schemaRunJobCreate   = "gcloud-560/run-jobs-create-v1"
	schemaRunJobUpdate   = "gcloud-560/run-jobs-update-v1"
	schemaRunJobList     = "gcloud-560/run-jobs-list-identity-v1"
	// WipeJobCommand is the fixed entrypoint inside the immutable wipe image.
	WipeJobCommand = bootstrap.WipeJobCommand
	maxRunJobArgs  = 16
	runJobFormat   = "json(metadata.name,metadata.uid,metadata.generation,spec.template.spec.template.spec.containers.image," +
		"spec.template.spec.template.spec.containers.command,spec.template.spec.template.spec.containers.args," +
		"spec.template.spec.template.spec.containers.resources.limits.cpu,spec.template.spec.template.spec.containers.resources.limits.memory," +
		"spec.template.spec.taskCount,spec.template.spec.parallelism," +
		"spec.template.spec.template.spec.maxRetries,spec.template.spec.template.spec.serviceAccountName," +
		"spec.template.spec.template.spec.timeoutSeconds,status.observedGeneration)"
	runJobIdentityFormat = "json(metadata.name,metadata.uid)"
	runJobRevisionDomain = "ctrldb.ctrlboard.dev/gcp/run-job-observation/v1"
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

// RunJobSpecFromDesired translates only a complete compiler-owned T7
// contract. No provider default or caller-selected argv can enter the job.
func RunJobSpecFromDesired(desired bootstrap.HarnessDesiredState) (RunJobSpec, error) {
	if !bootstrap.NightlyWipeContractMatches(desired) {
		return RunJobSpec{}, runError(RunFailureInvalid, "T7 desired state")
	}
	run := desired.NightlyWipe.RunJob
	return RunJobSpec{
		Name: desired.WipeRunJob, Region: desired.Region, ImageDigest: run.ImageReference,
		ServiceAccount: desired.WipePrincipal, Args: append([]string(nil), run.Args...),
		TaskTimeout: time.Duration(run.TaskTimeoutSeconds) * time.Second, CPU: run.CPU, Memory: run.Memory,
	}, nil
}

// RunJobObservation is the typed, provider-output-free result of describe,
// create, or update. Generation fields prove reconciliation completed.
type RunJobObservation struct {
	Present            bool
	Name               string
	Region             string
	Project            string
	ProviderID         string
	ImageDigest        string
	ServiceAccount     string
	Command            []string
	Args               []string
	MaxRetries         int64
	TaskTimeoutSeconds int64
	TaskCount          int64
	Parallelism        int64
	CPU                string
	Memory             string
	Generation         int64
	ObservedGeneration int64
	Matches            bool
	Revision           string
	seal               string
}

// Sealed reports whether this observation was produced unchanged by the
// adapter from strict provider JSON.
func (observed RunJobObservation) Sealed() bool {
	return observed.seal != "" && observed.seal == observed.Revision && observed.Revision == runJobObservationRevision(observed)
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
	return client.observeJob(ctx, spec)
}

// ObserveJobForBootstrap is the read-only pre-claim observation surface. It
// validates the complete sealed specification but issues no mutation.
func (client *RunClient) ObserveJobForBootstrap(ctx context.Context, spec RunJobSpec) (RunJobObservation, error) {
	if client == nil || client.boundary == nil && client.googleIdentity == nil || ctx == nil {
		return RunJobObservation{}, runError(RunFailureInvalid, "job observation")
	}
	if err := client.validateJobSpec(spec); err != nil {
		return RunJobObservation{}, err
	}
	return client.observeJob(ctx, spec)
}

// CreateJob creates the job in the foreground without executing it, then
// verifies the observed job equals the desired specification.
func (client *RunClient) CreateJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, before RunJobObservation, spec RunJobSpec) (RunJobObservation, error) {
	return client.writeJob(ctx, authorization, intent, resource, before, spec, "create", schemaRunJobCreate)
}

// UpdateJob replaces every managed field of an existing job in the foreground
// and verifies the result. It never executes the job.
func (client *RunClient) UpdateJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, before RunJobObservation, spec RunJobSpec) (RunJobObservation, error) {
	return client.writeJob(ctx, authorization, intent, resource, before, spec, "update", schemaRunJobUpdate)
}

func (client *RunClient) prepareJob(authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, spec RunJobSpec) error {
	if client == nil || client.boundary == nil && client.googleIdentity == nil {
		return runError(RunFailureInvalid, "client")
	}
	if err := client.authorize(authorization, intent, []bootstrap.DesiredResource{resource}, bootstrap.ResourceRunJob); err != nil {
		return err
	}
	if err := client.validateJobSpec(spec); err != nil {
		return err
	}
	expectedProviderID := "projects/" + client.project + "/regions/" + spec.Region + "/" + string(bootstrap.ResourceRunJob) + "/" + spec.Name
	if resource.ID != "test-wipe-job" || resource.Name != spec.Name || resource.Location != spec.Region ||
		resource.ProviderID != expectedProviderID || resource.ParentProviderID != "" {
		return runError(RunFailureUnauthorized, "job identity does not match the desired resource")
	}
	return nil
}

func (client *RunClient) writeJob(ctx context.Context, authorization RunMutationAuthorization, intent bootstrap.StepIntent, resource bootstrap.DesiredResource, before RunJobObservation, spec RunJobSpec, verb, source string) (RunJobObservation, error) {
	if ctx == nil {
		return RunJobObservation{}, runError(RunFailureInvalid, source)
	}
	if err := client.prepareJob(authorization, intent, resource, spec); err != nil {
		return RunJobObservation{}, err
	}
	stepContext, cancel := context.WithTimeout(ctx, time.Duration(intent.TimeoutSeconds)*time.Second)
	defer cancel()
	if !before.Sealed() || before.Name != spec.Name || before.Project != client.project || before.Region != spec.Region ||
		verb == "create" && before.Present ||
		verb == "update" && (!before.Present || before.ProviderID == "" || before.Generation <= 0 || before.ObservedGeneration != before.Generation) {
		return RunJobObservation{}, runError(RunFailureUnsealed, "job observation")
	}
	current, err := client.observeJob(stepContext, spec)
	if err != nil {
		return RunJobObservation{}, err
	}
	if current.Revision != before.Revision {
		return current, runError(RunFailureDrift, "job observation")
	}
	if err := client.revalidateAuthorization(authorization); err != nil {
		return RunJobObservation{}, err
	}
	var mutationErr error
	if client.googleIdentity != nil {
		_, mutationErr = client.googleRun(stepContext, source, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
			return nil, client.googleIdentity.runJobWrite(ctx, target, verb, spec)
		})
	} else {
		_, mutationErr = client.run(stepContext, source, client.arguments(runJobFormat, jobWriteArguments(verb, spec)...))
	}
	observed, err := client.observeJob(stepContext, spec)
	if err != nil {
		if mutationErr != nil {
			return RunJobObservation{}, runMutationError(mutationErr, RunFailureProcess, source, domain.MutationUnknown)
		}
		return RunJobObservation{}, runMutationError(err, RunFailureVerification, source, domain.MutationOccurred)
	}
	if mutationErr != nil {
		return observed, runMutationError(mutationErr, RunFailureProcess, source, domain.MutationUnknown)
	}
	if !observed.Present || !observed.Matches || observed.ObservedGeneration != observed.Generation ||
		verb == "update" && observed.ProviderID != before.ProviderID {
		return observed, runMutationError(runError(RunFailureVerification, source), RunFailureVerification, source, domain.MutationOccurred)
	}
	return observed, nil
}

func (client *RunClient) observeJob(ctx context.Context, spec RunJobSpec) (RunJobObservation, error) {
	var data []byte
	var err error
	if client.googleIdentity != nil {
		data, err = client.googleRun(ctx, schemaRunJobList, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
			return client.googleIdentity.runJobIdentities(ctx, target, spec.Region, spec.Name)
		})
	} else {
		data, err = client.run(ctx, schemaRunJobList, client.arguments(runJobIdentityFormat,
			"run", "jobs", "list", "--region="+spec.Region, "--filter=metadata.name="+spec.Name))
	}
	if err != nil {
		return RunJobObservation{}, err
	}
	var identities []struct {
		Metadata struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"metadata"`
	}
	if decodeNetworkProviderJSON(data, &identities) != nil || len(identities) > 1 {
		return RunJobObservation{}, runError(RunFailureSchema, schemaRunJobList)
	}
	if len(identities) == 0 {
		return sealRunJobObservation(RunJobObservation{Name: spec.Name, Region: spec.Region, Project: client.project}), nil
	}
	if identities[0].Metadata.Name != spec.Name || !validProviderUID(identities[0].Metadata.UID) {
		return RunJobObservation{}, runError(RunFailureSchema, schemaRunJobList)
	}
	observed, err := client.readJob(ctx, spec, schemaRunJobDescribe)
	if err != nil {
		return RunJobObservation{}, err
	}
	if observed.ProviderID != identities[0].Metadata.UID {
		return RunJobObservation{}, runError(RunFailureDrift, schemaRunJobDescribe)
	}
	return observed, nil
}

func (client *RunClient) readJob(ctx context.Context, spec RunJobSpec, source string) (RunJobObservation, error) {
	var data []byte
	var err error
	if client.googleIdentity != nil {
		data, err = client.googleRun(ctx, source, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
			return client.googleIdentity.runJobDescribe(ctx, target, spec.Region, spec.Name)
		})
	} else {
		data, err = client.run(ctx, source, client.arguments(runJobFormat, "run", "jobs", "describe", spec.Name, "--region="+spec.Region))
	}
	if err != nil {
		return RunJobObservation{}, err
	}
	return client.parseJob(data, spec, source)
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
		UID        string `json:"uid"`
		Generation int64  `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				TaskCount   int64 `json:"taskCount"`
				Parallelism int64 `json:"parallelism"`
				Template    struct {
					Spec struct {
						Containers []struct {
							Image     string   `json:"image"`
							Command   []string `json:"command"`
							Args      []string `json:"args"`
							Resources struct {
								Limits struct {
									CPU    string `json:"cpu"`
									Memory string `json:"memory"`
								} `json:"limits"`
							} `json:"resources"`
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
	if err := decodeNetworkProviderJSON(data, &wire); err != nil {
		return RunJobObservation{}, runError(RunFailureSchema, source)
	}
	if wire.Metadata.Name != spec.Name || !validProviderUID(wire.Metadata.UID) || wire.Metadata.Generation <= 0 ||
		wire.Status.ObservedGeneration < 0 || len(wire.Spec.Template.Spec.Template.Spec.Containers) != 1 {
		return RunJobObservation{}, runError(RunFailureSchema, source)
	}
	container := wire.Spec.Template.Spec.Template.Spec.Containers[0]
	task := wire.Spec.Template.Spec.Template.Spec
	observed := RunJobObservation{
		Present: true, Name: wire.Metadata.Name, Region: spec.Region, Project: client.project, ProviderID: wire.Metadata.UID,
		ImageDigest: container.Image, ServiceAccount: task.ServiceAccountName,
		Command: append([]string(nil), container.Command...), Args: append([]string(nil), container.Args...),
		MaxRetries: task.MaxRetries, TaskTimeoutSeconds: task.TimeoutSeconds,
		TaskCount: wire.Spec.Template.Spec.TaskCount, Parallelism: wire.Spec.Template.Spec.Parallelism,
		CPU: container.Resources.Limits.CPU, Memory: container.Resources.Limits.Memory,
		Generation: wire.Metadata.Generation, ObservedGeneration: wire.Status.ObservedGeneration,
	}
	observed.Matches = observed.ImageDigest == spec.ImageDigest && observed.ServiceAccount == spec.ServiceAccount &&
		equalStrings(observed.Command, []string{WipeJobCommand}) && equalStrings(observed.Args, spec.Args) &&
		observed.MaxRetries == 0 && observed.TaskTimeoutSeconds == int64(spec.TaskTimeout/time.Second)
	observed.Matches = observed.Matches && observed.TaskCount == 1 && observed.Parallelism == 1 &&
		observed.CPU == spec.CPU && observed.Memory == spec.Memory
	if !runSHA256Pattern.MatchString(strings.TrimPrefix(observed.ImageDigest[strings.LastIndex(observed.ImageDigest, "@")+1:], "sha256:")) {
		observed.Matches = false
	}
	return sealRunJobObservation(observed), nil
}

func validProviderUID(value string) bool {
	return runProviderUIDPattern.MatchString(value)
}

func sealRunJobObservation(observed RunJobObservation) RunJobObservation {
	observed.Revision = runJobObservationRevision(observed)
	observed.seal = observed.Revision
	return observed
}

func runJobObservationRevision(observed RunJobObservation) string {
	observed.Revision = ""
	observed.seal = ""
	encoded, err := json.Marshal(struct {
		Domain      string            `json:"domain"`
		Observation RunJobObservation `json:"observation"`
	}{Domain: runJobRevisionDomain, Observation: observed})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}
