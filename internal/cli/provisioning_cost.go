// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func (run *invocation) provisioningCost(args []string) int {
	set := newFlagSet("provision cost", run.stderr)
	path := set.String("plan", "", "saved deployment review artifact")
	account := set.String("account", "", "explicit account matching the reviewed plan")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	seconds := set.Int64("seconds", 0, "explicit continuous charged duration, at least 60 seconds")
	asJSON := set.Bool("json", false, "emit incomplete compute and disk cost receipt")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *path == "" || *account == "" || *executable == "" || *seconds < 60 {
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
	now, err := run.costTime(time.Time{})
	if err != nil {
		run.errorf("cost review clock unavailable")
		return ExitPreconditionFailed
	}
	review, err := plan.Review(now)
	if err != nil || review.Validity != "current" || review.Account != *account {
		run.errorf("cost requires a current plan for the explicit account")
		return ExitPreconditionFailed
	}
	client, err := run.readClient(*executable)
	if err != nil {
		run.errorf("cost reader unavailable: %v", err)
		return ExitPreconditionFailed
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	cost, err := client.ObservePlannedInfrastructureCost(ctx, plan, *seconds)
	if err != nil {
		run.errorf("infrastructure cost observation failed: %v", err)
		return ExitPreconditionFailed
	}
	finished, err := run.costTime(now)
	if err != nil || ctx.Err() != nil || !cost.FreshFor(plan, finished) {
		run.errorf("infrastructure pricing expired before output")
		return ExitStalePlan
	}
	if *asJSON {
		return run.writeJSON(json.RawMessage(cost.JSON()))
	}
	var receipt struct {
		Subtotal int64     `json:"subtotalMicros"`
		Until    time.Time `json:"validUntil"`
	}
	if json.Unmarshal(cost.JSON(), &receipt) != nil {
		return ExitError
	}
	run.outputf("Compute and disk subtotal: USD %d.%06d for %d seconds; quote valid until %s", receipt.Subtotal/1000000, receipt.Subtotal%1000000, *seconds, receipt.Until.Format(time.RFC3339))
	run.outputf("Incomplete deployment estimate: other service charges and workload assumptions remain unpriced. This subtotal cannot authorize apply or establish compliance with the monthly cost ceiling.")
	return ExitOK
}

// Pricing receipts retain subsecond acquisition times. Truncating the output
// clock could make a fresh receipt appear to come from the future.
func (run *invocation) costTime(notBefore time.Time) (time.Time, error) {
	now := run.environment.Now().UTC()
	if now.IsZero() || (!notBefore.IsZero() && now.Before(notBefore)) {
		return time.Time{}, errors.New("pricing clock unavailable or moved backward")
	}
	return now, nil
}
