// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

type sdkIdentitySnapshotTarget struct {
	Account string                  `json:"account"`
	Project string                  `json:"project"`
	Guard   *sdkIdentityGuardTarget `json:"guard,omitempty"`
}

func (t sdkIdentitySnapshotTarget) valid() bool {
	return iamHumanAccountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && (t.Guard == nil || (iamUniqueIDPattern.MatchString(t.Guard.ProjectNumber) && backupPolicyID.MatchString(t.Guard.PolicyID)))
}
func (c *ReadClient) identitySnapshotRequest() runner.Request {
	return runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 64 << 10, StderrLimitBytes: readStderrLimit}
}

// Reads through the selected identity boundary. Ordinary callers observe the
// provider afresh; long operations may explicitly reuse identity snapshots
// until a relevant mutation or withFreshReads forces a new observation.
func (c *ReadClient) readSDKIdentity(ctx context.Context, common commandContext) (commandContext, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return commandContext{}, &ReadError{kind: ReadFailureIdentity, source: schemaIdentity}
	}
	raw, err := c.identitySnapshot(ctx, sdkIdentitySnapshotTarget{Account: common.account, Project: common.project})
	if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
		return commandContext{}, identitySnapshotFailure(ctx, err)
	}
	return parseSDKIdentitySnapshot(raw.Stdout, common)
}

// identitySnapshotFailure keeps a mismatched account, project or project
// number an identity failure, while cancellation, timeouts and transport
// failures remain process failures.
func identitySnapshotFailure(ctx context.Context, err error) *ReadError {
	failure := &ReadError{kind: ReadFailureProcess, source: schemaIdentity}
	var readErr *ReadError
	if (ctx == nil || ctx.Err() == nil) && errors.As(err, &readErr) && readErr.kind == ReadFailureIdentity {
		failure.kind = ReadFailureIdentity
		failure.processReason = readErr.processReason
	}
	var processErr *processFailure
	if errors.As(err, &processErr) {
		failure.processReason = processErr.Error()
	}
	return failure
}

// parseSDKIdentitySnapshot reads the internal identity envelope built from
// official API reads. It is produced and consumed within one command run.
func parseSDKIdentitySnapshot(raw []byte, common commandContext) (commandContext, error) {
	fail := func() (commandContext, error) {
		return commandContext{}, &ReadError{kind: ReadFailureIdentity, source: schemaIdentity}
	}
	var wire map[string]json.RawMessage
	if len(raw) > 64<<10 || decodeProviderJSON(raw, &wire, false) != nil || len(wire) != 3 {
		return fail()
	}
	for _, key := range []string{"accounts", "configuration", "project"} {
		if len(wire[key]) == 0 {
			return fail()
		}
	}
	if verifyAuth(wire["accounts"], common.account) != nil || verifyConfiguration(wire["configuration"], common.account, common.project) != nil {
		return fail()
	}
	number, err := verifiedProjectNumber(wire["project"], common.project)
	if err != nil || (common.projectNumber != "" && common.projectNumber != number) {
		return fail()
	}
	common.projectNumber = number
	return common, nil
}
