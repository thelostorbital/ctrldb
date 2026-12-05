// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"path/filepath"
	"time"
)

type DiskReadinessEvidence interface {
	JSON() []byte
	ProjectNumber() string
	ValidUntil() time.Time
	FreshFor(provision.Plan, string, time.Time) bool
}
type DiskReadinessObserver interface {
	ObserveDiskReadiness(context.Context, provision.Plan, string) (DiskReadinessEvidence, error)
}
type diskReadinessClient struct{ client *gcp.ReadClient }

func (r diskReadinessClient) ObserveDiskReadiness(ctx context.Context, p provision.Plan, id string) (DiskReadinessEvidence, error) {
	return r.client.ObservePlannedDiskReadiness(ctx, p, id)
}

func (run *invocation) provisioningDisks(args []string) int {
	set := newFlagSet("provision check-disks", run.stderr)
	path := set.String("plan", "", "saved deployment review artifact")
	account := set.String("account", "", "explicit account matching the reviewed plan")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit read-only disk prerequisite evidence")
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
		run.errorf("disk checks require a current plan for the explicit account")
		return ExitPreconditionFailed
	}
	for _, id := range []string{"boot-disk", "data-disk"} {
		if _, err := plan.DiskRequest(id, started); err != nil {
			run.errorf("plan has no supported disk request: %v", err)
			return ExitPreconditionFailed
		}
	}
	reader := run.providers.DiskReadiness
	if reader == nil {
		client, err := run.readClient(*executable)
		if err != nil {
			run.errorf("disk reader unavailable: %v", err)
			return ExitPreconditionFailed
		}
		reader = diskReadinessClient{client}
	}
	until := started.Add(observation.MaxEvidenceLifetime)
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, until.Sub(started))
	defer cancel()
	ids := []string{"boot-disk", "data-disk"}
	proofs := make([]DiskReadinessEvidence, 0, len(ids))
	documents := make([]json.RawMessage, 0, len(ids))
	projectNumber := ""
	previous := started
	fresh := func() bool {
		now := run.environment.Now().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return false
		}
		previous = now
		for i, p := range proofs {
			if p == nil || p.ProjectNumber() != projectNumber || !p.FreshFor(plan, ids[i], now) || !now.Before(p.ValidUntil()) {
				return false
			}
		}
		return true
	}
	for _, id := range ids {
		if !fresh() {
			run.errorf("disk readiness expired before provider read")
			return ExitStalePlan
		}
		callCtx, stop := context.WithTimeout(ctx, until.Sub(previous))
		proof, err := reader.ObserveDiskReadiness(callCtx, plan, id)
		interrupted := callCtx.Err() != nil
		stop()
		if interrupted {
			run.errorf("disk readiness observation interrupted")
			return ExitPreconditionFailed
		}
		if err != nil {
			run.errorf("%s readiness failed: %v", id, err)
			return ExitPreconditionFailed
		}
		if proof == nil {
			run.errorf("disk readiness evidence missing")
			return ExitPreconditionFailed
		}
		if proof.ProjectNumber() == "" || (projectNumber != "" && proof.ProjectNumber() != projectNumber) {
			run.errorf("disk readiness project identity missing or changed")
			return ExitPreconditionFailed
		}
		projectNumber = proof.ProjectNumber()
		proofs = append(proofs, proof)
		if proof.ValidUntil().Before(until) {
			until = proof.ValidUntil()
		}
		if !fresh() {
			run.errorf("disk readiness evidence expired or changed scope")
			return ExitStalePlan
		}
		document := proof.JSON()
		if len(document) == 0 || !json.Valid(document) {
			run.errorf("disk readiness receipt missing or invalid")
			return ExitPreconditionFailed
		}
		documents = append(documents, append(json.RawMessage(nil), document...))
	}
	if !fresh() {
		run.errorf("disk readiness expired before output")
		return ExitStalePlan
	}
	if *asJSON {
		return run.writeJSON(struct {
			Schema             string            `json:"schema"`
			Scope              string            `json:"scope"`
			PlanSHA256         string            `json:"planSha256"`
			Account            string            `json:"account"`
			Project            string            `json:"project"`
			ProjectNumber      string            `json:"projectNumber"`
			ObservedAt         time.Time         `json:"observedAt"`
			ValidUntil         time.Time         `json:"validUntil"`
			Disks              []json.RawMessage `json:"disks"`
			MutationAuthorized bool              `json:"mutationAuthorized"`
		}{"ProvisioningDiskReadinessV1", "disk-prerequisites-only", review.DocumentSHA256, review.Account, review.Project, projectNumber, started, until, documents, false})
	}
	run.outputf("boot and data disk prerequisites verified until %s; approval, creation custody and provisioning apply remain unverified", until.Format(time.RFC3339))
	return ExitOK
}
