// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func (r backupAccessReader) googleContextIAMBatch(ctx context.Context, target sdkIAMContextBatchTarget) (runner.Result, error) {
	if r.client == nil || r.client.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !target.valid() || runner.ValidateRequest(r.request) != nil || !r.runtime.matches(r.client.boundary) {
		return runner.Result{}, errBackupDeny
	}
	environment, err := runner.EnvironmentStrings(r.request)
	if err != nil || r.request.Executable != r.client.boundary.configuredExecutable || !equalStrings(environment, r.client.boundary.environment) {
		return runner.Result{}, errBackupDeny
	}
	bounded, cancel := context.WithTimeout(ctx, r.request.Timeout)
	defer cancel()
	raw, err := r.client.googleIdentity.contextIAMBatch(bounded, target)
	if err != nil || int64(len(raw)) > r.request.StdoutLimitBytes || bounded.Err() != nil {
		return runner.Result{}, errBackupDeny
	}
	return runner.Result{Stdout: raw}, nil
}

func (r *googleIdentityReader) contextIAMBatch(ctx context.Context, target sdkIAMContextBatchTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errBackupDeny
	}
	encoded, err := json.Marshal(target)
	if err != nil || len(encoded) > 128<<10 {
		return nil, errBackupDeny
	}
	identity := googleIdentityTarget{target.Account, target.Project, target.ProjectNumber}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, err
	}
	// The complete ordered matrix shares one credential instance and one quota
	// retry budget. A later failure must never publish earlier successful rows.
	var retry googleContextIAMRetry
	raw := []byte{'['}
	for n, probe := range target.Probes {
		single := sdkIAMContextTarget{Account: target.Account, Project: target.Project, ProjectNumber: target.ProjectNumber, Probe: probe}
		row, err := r.contextIAMWithCredentials(ctx, single, creds, &retry)
		if err != nil {
			return nil, errBackupDeny
		}
		if n > 0 {
			raw = append(raw, ',')
		}
		if len(raw)+len(row)+1 > 128<<10 {
			return nil, errBackupDeny
		}
		raw = append(raw, row...)
	}
	if ctx.Err() != nil {
		return nil, errBackupDeny
	}
	return append(raw, ']'), nil
}
