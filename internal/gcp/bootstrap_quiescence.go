// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

const bootstrapActivitySchema = "ctrldb.ctrlboard.dev/bootstrap-provider-activity/v1"
const bootstrapExecutionListFormat = "json(metadata.name,metadata.namespace,metadata.uid,metadata.generation,metadata.labels,status.observedGeneration,status.runningCount,status.completionTime,status.conditions.type,status.conditions.status)"

// BootstrapProviderActivity is an expiring read-only observation. It describes
// Compute activity in the explicit global/region/zone scopes and executions of
// the configured wipe job. It grants no mutation or lock-release capability.
type BootstrapProviderActivity struct {
	Account           string
	Project           string
	Region            string
	Zone              string
	Job               string
	PreflightRevision string
	ObservedAt        time.Time
	ValidUntil        time.Time
	Quiescent         bool
	EvidenceSHA256    string
	Revision          string
	seal              string
}

func (value BootstrapProviderActivity) Sealed() bool {
	return value.seal != "" && value.seal == value.Revision && value.Revision == bootstrapActivityRevision(value)
}

func bootstrapActivityRevision(value BootstrapProviderActivity) string {
	value.Revision, value.seal = "", ""
	hash, _ := iamHashCanonical(struct {
		Schema      string                    `json:"schema"`
		Observation BootstrapProviderActivity `json:"observation"`
	}{bootstrapActivitySchema, value})
	return hash
}

// ObserveBootstrapActivity requires a complete fresh harness preflight, then
// reads each Compute operation scope separately to avoid relying on a partial
// aggregated response. SDK lists are unbounded by item count and follow pages;
// the process boundary still limits elapsed time and output bytes. Unknown or
// interrupted reads return no sealed observation.
func (client *ReadClient) ObserveBootstrapActivity(ctx context.Context, request HarnessReadRequest) (BootstrapProviderActivity, error) {
	preflight, err := client.ObserveHarness(ctx, request)
	if err != nil {
		return BootstrapProviderActivity{}, err
	}
	common := commandContext{account: request.Account, project: request.Configuration.Project(), region: request.Configuration.Region(), zone: request.Configuration.Zone()}
	projectOutput, err := client.run(ctx, schemaProject, projectArguments(common))
	if err != nil {
		return BootstrapProviderActivity{}, err
	}
	projectNumber, err := verifiedProjectNumber(projectOutput, common.project)
	if err != nil {
		return BootstrapProviderActivity{}, &ReadError{kind: ReadFailureIdentity, source: schemaProject}
	}
	quiescent := true
	evidence := make([]json.RawMessage, 0, 4)
	for _, scope := range []string{"--global", "--regions=" + common.region, "--zones=" + common.zone} {
		args := globalArguments(common, "compute", "operations", "list", scope, "--filter=status!=DONE", "--format=json(id,name,status)")
		encoded, err := client.run(ctx, bootstrapActivitySchema, args)
		if err != nil {
			return BootstrapProviderActivity{}, err
		}
		var pending []json.RawMessage
		if decodeNetworkProviderJSON(encoded, &pending) != nil || pending == nil {
			return BootstrapProviderActivity{}, &ReadError{kind: ReadFailureSchema, source: bootstrapActivitySchema}
		}
		// Any returned entry blocks, even a malformed or unexpectedly DONE
		// entry. An empty typed list is the only accepted absence proof.
		quiescent = quiescent && len(pending) == 0
		evidence = append(evidence, encoded)
	}
	job := request.Configuration.WipeRunJob()
	args := globalArguments(common, "run", "jobs", "executions", "list", "--region="+common.region, "--job="+job, "--format="+bootstrapExecutionListFormat)
	encoded, err := client.run(ctx, bootstrapActivitySchema, args)
	if err != nil {
		return BootstrapProviderActivity{}, err
	}
	terminal, err := bootstrapExecutionsTerminal(encoded, common.project, projectNumber, job, client.clock().UTC())
	if err != nil {
		return BootstrapProviderActivity{}, err
	}
	evidence = append(evidence, encoded)
	now := client.clock().UTC()
	if now.Before(preflight.ObservedAt()) || !now.Before(preflight.ValidUntil()) {
		return BootstrapProviderActivity{}, &ReadError{kind: ReadFailureInvalid, source: "expired provider activity"}
	}
	digest, err := iamHashCanonical(evidence)
	if err != nil {
		return BootstrapProviderActivity{}, err
	}
	value := BootstrapProviderActivity{
		Account: common.account, Project: common.project, Region: common.region, Zone: common.zone,
		Job: job, PreflightRevision: preflight.Revision(), ObservedAt: preflight.ObservedAt(),
		ValidUntil: preflight.ValidUntil(), Quiescent: quiescent && terminal, EvidenceSHA256: digest,
	}
	value.Revision = bootstrapActivityRevision(value)
	value.seal = value.Revision
	return value, nil
}

type bootstrapExecutionActivityWire struct {
	Metadata struct {
		Name       string            `json:"name"`
		Namespace  string            `json:"namespace"`
		UID        string            `json:"uid"`
		Generation int64             `json:"generation"`
		Labels     map[string]string `json:"labels"`
	} `json:"metadata"`
	Status struct {
		ObservedGeneration int64  `json:"observedGeneration"`
		RunningCount       int64  `json:"runningCount"`
		CompletionTime     string `json:"completionTime"`
		Conditions         []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

func bootstrapExecutionsTerminal(encoded []byte, project, projectNumber, job string, now time.Time) (bool, error) {
	var executions []bootstrapExecutionActivityWire
	if decodeNetworkProviderJSON(encoded, &executions) != nil || executions == nil {
		return false, &ReadError{kind: ReadFailureSchema, source: bootstrapActivitySchema}
	}
	seen := make(map[string]bool, len(executions))
	allTerminal := true
	for _, execution := range executions {
		meta, status := execution.Metadata, execution.Status
		if !runJobNamePattern.MatchString(meta.Name) || !strings.HasPrefix(meta.Name, job+"-") ||
			!validProviderUID(meta.UID) || seen[meta.UID] || (meta.Namespace != project && meta.Namespace != projectNumber) ||
			meta.Labels["run.googleapis.com/job"] != job || meta.Generation <= 0 || status.RunningCount < 0 {
			return false, &ReadError{kind: ReadFailureIdentity, source: bootstrapActivitySchema}
		}
		seen[meta.UID] = true
		completed := 0
		successful := false
		types := make(map[string]bool)
		for _, condition := range status.Conditions {
			if condition.Type == "" || types[condition.Type] || (condition.Status != "True" && condition.Status != "False" && condition.Status != "Unknown") {
				return false, &ReadError{kind: ReadFailureSchema, source: bootstrapActivitySchema}
			}
			types[condition.Type] = true
			if condition.Type == "Completed" {
				completed++
				successful = condition.Status == "True"
			}
		}
		if status.CompletionTime == "" {
			allTerminal = false
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, status.CompletionTime)
		if err != nil || at.Location() != time.UTC || at.After(now) {
			return false, &ReadError{kind: ReadFailureSchema, source: bootstrapActivitySchema}
		}
		allTerminal = allTerminal && completed == 1 && successful && status.RunningCount == 0 && status.ObservedGeneration == meta.Generation
	}
	return allTerminal, nil
}
