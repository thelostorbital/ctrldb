// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// NetworkReadinessEvidence is one live, plan-bound read-only observation. It
// cannot authorize insertion or cleanup. Tests can supply a rejecting reader;
// command mode uses the sealed GCP read client.
type NetworkReadinessEvidence interface {
	JSON() []byte
	ProjectNumber() string
	ValidUntil() time.Time
	FreshFor(provision.Plan, time.Time) bool
}

type NetworkReadinessObserver interface {
	ObserveNetworkReadiness(context.Context, provision.Plan) (NetworkReadinessEvidence, error)
}

type networkReadinessClient struct{ client *gcp.ReadClient }

func (r networkReadinessClient) ObserveNetworkReadiness(ctx context.Context, plan provision.Plan) (NetworkReadinessEvidence, error) {
	return r.client.ObservePlannedNetworkPermissions(ctx, plan)
}

// provisioningNetwork proves only the reviewed network's current creation IAM
// decision and exact absence. The receipt is immediately re-observed at apply;
// this command neither acquires ownership nor gains mutation capability.
func (run *invocation) provisioningNetwork(args []string) int {
	set := newFlagSet("provision check-network", run.stderr)
	path := set.String("plan", "", "saved deployment review artifact")
	account := set.String("account", "", "explicit account matching the reviewed plan")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit read-only network prerequisite evidence")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *path == "" || *account == "" || !filepath.IsAbs(*executable) {
		return ExitUsage
	}
	raw, err := readLocalArtifact(*path, provision.MaxPlanBytes)
	if err != nil {
		run.errorf("read deployment plan: %v", err)
		return ExitPreconditionFailed
	}
	plan, err := provision.Parse(raw)
	if err != nil {
		run.errorf("deployment plan rejected: %v", err)
		return ExitPreconditionFailed
	}
	started := run.environment.Now().UTC()
	review, err := plan.Review(started)
	if started.IsZero() || err != nil || review.Validity != "current" || review.Account != *account {
		run.errorf("network checks require a current plan for the explicit account")
		return ExitPreconditionFailed
	}
	requests, err := plan.NetworkRequests(started)
	if err != nil {
		run.errorf("plan has no supported network request: %v", err)
		return ExitPreconditionFailed
	}
	networks := 0
	for _, request := range requests {
		if request.ResourceID == "network" && request.Collection == "networks" && request.Project == review.Project && request.Region == "" {
			networks++
		}
	}
	if networks != 1 {
		run.errorf("plan has no unique supported network request")
		return ExitPreconditionFailed
	}
	reader := run.providers.NetworkReadiness
	if reader == nil {
		client, err := run.readClient(*executable)
		if err != nil {
			run.errorf("network reader unavailable: %v", err)
			return ExitPreconditionFailed
		}
		reader = networkReadinessClient{client}
	}
	until := started.Add(observation.MaxEvidenceLifetime)
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, until.Sub(started))
	defer cancel()
	proof, err := reader.ObserveNetworkReadiness(ctx, plan)
	if ctx.Err() != nil || err != nil || proof == nil {
		run.errorf("network readiness observation failed or was interrupted")
		return ExitPreconditionFailed
	}
	finished := run.environment.Now().UTC()
	if finished.Before(started) || !finished.Before(until) || !proof.FreshFor(plan, finished) || proof.ProjectNumber() == "" || !finished.Before(proof.ValidUntil()) {
		run.errorf("network readiness evidence expired or changed scope")
		return ExitStalePlan
	}
	if proof.ValidUntil().Before(until) {
		until = proof.ValidUntil()
	}
	document := proof.JSON()
	if len(document) == 0 || len(document) > 128<<10 || !json.Valid(document) {
		run.errorf("network readiness receipt missing or invalid")
		return ExitPreconditionFailed
	}
	if *asJSON {
		return run.writeJSON(struct {
			Schema             string          `json:"schema"`
			Scope              string          `json:"scope"`
			PlanSHA256         string          `json:"planSha256"`
			Account            string          `json:"account"`
			Project            string          `json:"project"`
			ProjectNumber      string          `json:"projectNumber"`
			ObservedAt         time.Time       `json:"observedAt"`
			ValidUntil         time.Time       `json:"validUntil"`
			Permissions        json.RawMessage `json:"permissions"`
			MutationAuthorized bool            `json:"mutationAuthorized"`
		}{"ProvisioningNetworkReadinessV1", "network-prerequisites-only", review.DocumentSHA256, review.Account, review.Project, proof.ProjectNumber(), started, until, document, false})
	}
	run.outputf("reviewed network creation permissions and absence verified until %s; approval, creation custody and provisioning apply remain unverified", until.Format(time.RFC3339))
	return ExitOK
}
