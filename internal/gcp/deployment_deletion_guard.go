// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// A readback pin is not creation custody or proof of propagation. Admission must
// separately establish original ownership and effective denial under the
// documented trusted-administrator boundary. This reader never installs,
// repairs or deletes a policy.
type deploymentDeletionGuardRequest struct {
	Account, Project, ProjectNumber, PolicyID string
	Original                                  json.RawMessage
}
type deploymentDeletionGuardObservation struct {
	original               []byte
	observedAt, validUntil time.Time
}
type deploymentDeletionGuardWire struct {
	Name        string            `json:"name"`
	UID         string            `json:"uid"`
	Kind        string            `json:"kind"`
	Etag        string            `json:"etag"`
	CreateTime  string            `json:"createTime"`
	UpdateTime  string            `json:"updateTime"`
	DisplayName string            `json:"displayName"`
	Annotations map[string]string `json:"annotations"`
	Rules       []struct {
		DenyRule struct {
			DeniedPrincipals  []string `json:"deniedPrincipals"`
			DeniedPermissions []string `json:"deniedPermissions"`
		} `json:"denyRule"`
	} `json:"rules"`
}

func parseDeploymentDeletionGuard(raw []byte, r deploymentDeletionGuardRequest, now time.Time) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errBackupDeny }
	if !iamHumanAccountPattern.MatchString(r.Account) || !runProjectPattern.MatchString(r.Project) || !iamUniqueIDPattern.MatchString(r.ProjectNumber) || !backupPolicyID.MatchString(r.PolicyID) || !iamValidUTC(now) || len(raw) > 64<<10 {
		return fail()
	}
	var w deploymentDeletionGuardWire
	if decodeProviderJSON(raw, &w, false) != nil {
		return fail()
	}
	// Comparing untyped and typed canonical encodings also rejects case aliases,
	// missing fields and null scalar values accepted by encoding/json.
	var untyped any
	if json.Unmarshal(raw, &untyped) != nil {
		return fail()
	}
	encoded, err := json.Marshal(w)
	canonical, otherErr := json.Marshal(untyped)
	if err != nil || otherErr != nil || !exactGuardJSON(canonical, encoded) {
		return fail()
	}
	name := "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + r.ProjectNumber + "/denypolicies/" + r.PolicyID
	if w.Name != name || !backupUID.MatchString(w.UID) || w.Kind != "DenyPolicy" || !iamEtagPattern.MatchString(w.Etag) || w.DisplayName == "" || len(w.DisplayName) > 256 || len(w.Annotations) == 0 || len(w.Annotations) > 16 || len(w.Rules) != 1 {
		return fail()
	}
	created, e1 := time.Parse(time.RFC3339Nano, w.CreateTime)
	updated, e2 := time.Parse(time.RFC3339Nano, w.UpdateTime)
	if e1 != nil || e2 != nil || !iamValidUTC(created) || !iamValidUTC(updated) || updated.Before(created) || updated.After(now) {
		return fail()
	}
	rule := w.Rules[0].DenyRule
	if len(rule.DeniedPrincipals) != 1 || rule.DeniedPrincipals[0] != "principalSet://goog/public:all" || len(rule.DeniedPermissions) != 2 {
		return fail()
	}
	seen := map[string]bool{}
	for _, p := range rule.DeniedPermissions {
		if seen[p] || (p != "storage.googleapis.com/buckets.delete" && p != "cloudresourcemanager.googleapis.com/projects.delete") {
			return fail()
		}
		seen[p] = true
	}
	return encoded, nil
}

// Compare typed and untyped canonical maps without depending on struct field order.
func exactGuardJSON(raw, encoded []byte) bool {
	var value any
	if json.Unmarshal(encoded, &value) != nil {
		return false
	}
	expected, err := json.Marshal(value)
	return err == nil && bytes.Equal(raw, expected)
}

func (c *ReadClient) observeDeploymentDeletionGuard(ctx context.Context, r deploymentDeletionGuardRequest) (deploymentDeletionGuardObservation, error) {
	fail := func() (deploymentDeletionGuardObservation, error) {
		return deploymentDeletionGuardObservation{}, errBackupDeny
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	original, err := parseDeploymentDeletionGuard(r.Original, r, started)
	if err != nil {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	previous := started
	fresh := func() bool {
		now := c.clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return ok
	}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil || !fresh() {
		return fail()
	}
	common, _, err := c.readSDKIdentity(ctx, runtime, commandContext{account: r.Account, project: r.Project, projectNumber: r.ProjectNumber})
	if err != nil || common.projectNumber != r.ProjectNumber || !fresh() {
		return fail()
	}
	for n := 0; n < 2; n++ {
		raw, err := c.readDeletionGuardPolicy(ctx, common, r.PolicyID)
		if err != nil || !fresh() {
			return fail()
		}
		current, err := parseDeploymentDeletionGuard(raw, r, previous)
		if err != nil || !bytes.Equal(original, current) {
			return fail()
		}
	}
	after, _, err := c.readSDKIdentity(ctx, runtime, common)
	if err != nil || after != common || !fresh() {
		return fail()
	}
	return deploymentDeletionGuardObservation{bytes.Clone(original), started, until}, nil
}

// Keep the legacy schema name for explicitly selected SDK readers. The Go
// transport returns the same complete v2 policy; original-custody validation
// stays with parseDeploymentDeletionGuard and the enclosing identity bracket.
func (c *ReadClient) readDeletionGuardPolicy(ctx context.Context, common commandContext, id string) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.readBackupDenyPolicy(ctx, common, id)
	}
	return c.run(ctx, "DeploymentDeletionGuardV1", globalArguments(common, "iam", "policies", "get", id, "--attachment-point=cloudresourcemanager.googleapis.com/projects/"+common.projectNumber, "--kind=denypolicies", "--format=json"))
}
