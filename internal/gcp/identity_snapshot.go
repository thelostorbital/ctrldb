// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/json"

	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed identity_snapshot.py
var sdkIdentitySnapshotProgram string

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
func (c *ReadClient) readSDKIdentity(ctx context.Context, runtime sdkRuntime, common commandContext) (commandContext, string, error) {
	fail := func() (commandContext, string, error) {
		return commandContext{}, "", &ReadError{kind: ReadFailureIdentity, source: "SDKIdentitySnapshotV1"}
	}
	if c == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	raw, err := c.identitySnapshot(ctx, runtime, sdkIdentitySnapshotTarget{Account: common.account, Project: common.project})
	if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
		return fail()
	}
	return parseSDKIdentitySnapshot(raw.Stdout, common)
}
func parseSDKIdentitySnapshot(raw []byte, common commandContext) (commandContext, string, error) {
	fail := func() (commandContext, string, error) {
		return commandContext{}, "", &ReadError{kind: ReadFailureIdentity, source: "SDKIdentitySnapshotV1"}
	}
	var wire map[string]json.RawMessage
	if len(raw) > 64<<10 || decodeProviderJSON(raw, &wire, false) != nil || len(wire) != 4 {
		return fail()
	}
	for _, key := range []string{"version", "accounts", "configuration", "project"} {
		if len(wire[key]) == 0 {
			return fail()
		}
	}
	version, err := parseVersion(wire["version"])
	if err != nil || !observation.IsSupportedGcloudVersion(version) || verifyAuth(wire["accounts"], common.account) != nil || verifyConfiguration(wire["configuration"], common.account, common.project) != nil {
		return fail()
	}
	number, err := verifiedProjectNumber(wire["project"], common.project)
	if err != nil || (common.projectNumber != "" && common.projectNumber != number) {
		return fail()
	}
	common.projectNumber = number
	return common, version, nil
}
