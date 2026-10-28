// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed replication_iam.py
var sdkReplicationIAMProgram string

type sdkReplicationIAMTarget struct {
	Account    string `json:"account"`
	Project    string `json:"project"`
	Principal  string `json:"principal"`
	Permission string `json:"permission"`
	Resource   string `json:"resource"`
}

func (t sdkReplicationIAMTarget) valid() bool {
	if !iamHumanAccountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) || (!iamHumanAccountPattern.MatchString(t.Principal) && !iamServiceAccountEmailPattern.MatchString(t.Principal)) {
		return false
	}
	switch t.Permission {
	case "storagetransfer.jobs.run", "storagetransfer.jobs.create", "storagetransfer.jobs.update", "storagetransfer.jobs.delete":
		return t.Resource == "//cloudresourcemanager.googleapis.com/projects/"+t.Project
	case "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.actAs":
		prefix := "//iam.googleapis.com/projects/" + t.Project + "/serviceAccounts/"
		if !strings.HasPrefix(t.Resource, prefix) {
			return false
		}
		leaf := strings.TrimPrefix(t.Resource, prefix)
		return iamUniqueIDPattern.MatchString(leaf) || (iamServiceAccountEmailPattern.MatchString(leaf) && strings.HasSuffix(leaf, "@"+t.Project+".iam.gserviceaccount.com"))
	}
	return false
}

// No condition attributes are fabricated for these control-plane permissions.
// The full resource and principal tuple must be echoed exactly; unknown policy
// evaluation cannot prove a grant, absence of allow, or explicit deny.
func parseReplicationIAM(raw []byte, target sdkReplicationIAMTarget, expected backupAccessExpectation) (projectIAMDecision, error) {
	if !target.valid() {
		return projectIAMDecision{}, errBackupDeny
	}
	decision, err := parseIAMDecision(raw, target.Principal, target.Resource, target.Permission)
	if err != nil || !backupAccessMatches(decision, expected) {
		return projectIAMDecision{}, errBackupDeny
	}
	return decision, nil
}
func (r backupAccessReader) readReplicationDecision(ctx context.Context, probe backupReplicationProbe) (projectIAMDecision, error) {
	if r.client == nil || ctx == nil || ctx.Err() != nil {
		return projectIAMDecision{}, errBackupDeny
	}
	target := sdkReplicationIAMTarget{r.common.account, r.common.project, probe.Principal, probe.Permission, probe.Resource}
	var raw runner.Result
	var err error
	if r.client.googleIdentity != nil {
		raw, err = r.googleReplicationIAM(ctx, target)
	} else {
		raw, err = r.client.boundary.runSDKReplicationIAM(ctx, r.request, r.runtime, target)
	}
	if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
		return projectIAMDecision{}, errBackupDeny
	}
	return parseReplicationIAM(raw.Stdout, target, probe.Expected)
}
