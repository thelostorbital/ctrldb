// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed iam_context_batch.py
var sdkIAMContextBatchProgram string

// Small matrices share SDK startup only. No IAM decision is inferred; a long
// operation may reuse a recent identical matrix until any provider mutation.
type sdkIAMContextBatchTarget struct {
	Account       string     `json:"account"`
	Project       string     `json:"project"`
	ProjectNumber string     `json:"projectNumber"`
	Probes        []IAMProbe `json:"probes"`
}

func (t sdkIAMContextBatchTarget) valid() bool {
	if len(t.Probes) == 0 || len(t.Probes) > 16 {
		return false
	}
	seen := map[IAMProbe]bool{}
	for _, p := range t.Probes {
		if !(sdkIAMContextTarget{Account: t.Account, Project: t.Project, ProjectNumber: t.ProjectNumber, Probe: p}).valid() {
			return false
		}
		p.StepID = ""
		p.Expected = ""
		if seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}
func (r backupAccessReader) readDecisions(ctx context.Context, probes []backupAccessProbe) ([]backupAccessDecision, error) {
	if r.client == nil || ctx == nil || ctx.Err() != nil || len(probes) == 0 || len(probes) > 16 {
		return nil, errBackupDeny
	}
	probes = append([]backupAccessProbe(nil), probes...)
	target := sdkIAMContextBatchTarget{Account: r.common.account, Project: r.common.project, ProjectNumber: r.common.projectNumber}
	for _, p := range probes {
		switch p.Expectation {
		case backupAccessGranted, backupAccessDenied, backupAccessNoGrant:
		default:
			return nil, errBackupDeny
		}
		target.Probes = append(target.Probes, p.Probe)
	}
	if !target.valid() {
		return nil, errBackupDeny
	}
	raw, err := r.client.reusedRead(ctx, "iam-batch", target, nil, func() (runner.Result, error) {
		if r.client.googleIdentity != nil {
			return r.googleContextIAMBatch(ctx, target)
		}
		return r.client.boundary.runSDKIAMContextBatch(ctx, r.request, r.runtime, target)
	})
	if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
		return nil, errBackupDeny
	}
	return parseIAMContextBatch(raw.Stdout, target, probes)
}
func parseIAMContextBatch(raw []byte, target sdkIAMContextBatchTarget, probes []backupAccessProbe) ([]backupAccessDecision, error) {
	if !target.valid() || len(raw) > 128<<10 || len(probes) != len(target.Probes) {
		return nil, errBackupDeny
	}
	var rows []json.RawMessage
	if decodeProviderJSON(raw, &rows, false) != nil || len(rows) != len(probes) {
		return nil, errBackupDeny
	}
	decisions := make([]backupAccessDecision, 0, len(rows))
	for n, row := range rows {
		if probes[n].Probe != target.Probes[n] {
			return nil, errBackupDeny
		}
		single := sdkIAMContextTarget{Account: target.Account, Project: target.Project, ProjectNumber: target.ProjectNumber, Probe: target.Probes[n]}
		d, err := parseBackupAccessDecision(row, single, probes[n].Expectation)
		if err != nil {
			return nil, errBackupDeny
		}
		decisions = append(decisions, d)
	}
	return decisions, nil
}
