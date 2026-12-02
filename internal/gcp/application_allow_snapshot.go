// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

type applicationScopedAllowPolicy struct {
	Scope  string    `json:"scope"`
	Policy iamPolicy `json:"policy"`
}

type applicationAllowSnapshot struct {
	Ancestors []backupAuditAncestor          `json:"ancestors"`
	Policies  []applicationScopedAllowPolicy `json:"policies"`
	Roles     []IAMRoleObservation           `json:"roles"`
}

// Unknown principal forms, groups, domains, principal sets and deleted members
// remain possible matches. Conditions are never evaluated as false here. Only
// an explicit, well-formed different identity can be excluded.
func applicationAllowMemberMayMatch(member, principal string) bool {
	if !iamServiceAccountEmailPattern.MatchString(principal) {
		return true
	}
	if strings.HasPrefix(member, "serviceAccount:") {
		email := strings.TrimPrefix(member, "serviceAccount:")
		// Provider-managed service accounts use several email forms beyond the
		// user-managed account syntax accepted for rotation participants.
		if iamHumanAccountPattern.MatchString(email) {
			return email == principal
		}
	}
	if strings.HasPrefix(member, "user:") && iamHumanAccountPattern.MatchString(strings.TrimPrefix(member, "user:")) {
		return strings.TrimPrefix(member, "user:") == principal
	}
	return true
}

func applicationAllowBindingMayMatch(binding iamPolicyBinding, principals []string) bool {
	for _, member := range binding.Members {
		for _, principal := range principals {
			if applicationAllowMemberMayMatch(member, principal) {
				return true
			}
		}
	}
	return false
}

func applicationAllowRoleNames(policies []applicationScopedAllowPolicy, principals []string) []string {
	var names []string
	for _, scoped := range policies {
		for _, binding := range scoped.Policy.Bindings {
			if applicationAllowBindingMayMatch(binding, principals) {
				names = append(names, binding.Role)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// applicationAllowPolicy accepts one complete allow policy with its bindings,
// conditions and revision. Null values and unknown fields are refused.
func applicationAllowPolicy(raw []byte) (iamPolicy, error) {
	if len(raw) == 0 || int64(len(raw)) > readStdoutLimit || applicationAllowHasNull(raw) || !backupAuditExactJSON(raw, "bindings role members condition expression title description etag version") {
		return iamPolicy{}, errApplicationSecretState
	}
	policy, err := iamParsePolicy(raw)
	if err != nil || len(policy.Bindings) > 2000 {
		return iamPolicy{}, errApplicationSecretState
	}
	return policy, nil
}

// readApplicationAllowAncestry reads the project ancestry afresh and binds the
// project row to its number, as the policy scopes name it.
func (r backupAccessReader) readApplicationAllowAncestry(ctx context.Context) ([]backupAuditAncestor, error) {
	items, err := r.client.readProjectAncestry(withFreshReads(ctx), r.common, "ApplicationAllowAncestry")
	if err != nil || len(items) == 0 || len(items) > 12 || ctx.Err() != nil {
		return nil, errApplicationSecretState
	}
	items = slices.Clone(items)
	items[0].ID = r.common.projectNumber
	return items, nil
}

// readApplicationAllowSnapshot reads, always afresh through the official Go
// clients, the secret's direct allow policy and every ancestor's allow
// policy between two equal ancestry reads, then every role that a binding
// possibly matching one of the principals names, followed by a third equal
// ancestry read. Any failure, drift or limit breach returns no evidence.
func (r backupAccessReader) readApplicationAllowSnapshot(ctx context.Context, secret string, principals []string) (applicationAllowSnapshot, error) {
	fail := func() (applicationAllowSnapshot, error) { return applicationAllowSnapshot{}, errApplicationSecretState }
	if r.client == nil || ctx == nil || ctx.Err() != nil || len(principals) == 0 || !iamHumanAccountPattern.MatchString(r.common.account) || !runProjectPattern.MatchString(r.common.project) || !iamUniqueIDPattern.MatchString(r.common.projectNumber) {
		return fail()
	}
	for _, principal := range principals {
		if !iamServiceAccountEmailPattern.MatchString(principal) {
			return fail()
		}
	}
	prefix := "projects/" + r.common.projectNumber + "/secrets/"
	id := strings.TrimPrefix(secret, prefix)
	if !strings.HasPrefix(secret, prefix) || !validTeardownSecretID(id) {
		return fail()
	}
	// Always fresh: this evidence must not reuse operation-level caches.
	fresh := withFreshReads(ctx)
	before, err := r.readApplicationAllowAncestry(ctx)
	if err != nil {
		return fail()
	}
	snapshot := applicationAllowSnapshot{Ancestors: before, Policies: []applicationScopedAllowPolicy{}, Roles: []IAMRoleObservation{}}
	raw, err := r.client.readEscrowSecretPolicy(fresh, r.common, id)
	if err != nil || ctx.Err() != nil {
		return fail()
	}
	policy, err := applicationAllowPolicy(raw)
	if err != nil {
		return fail()
	}
	snapshot.Policies = append(snapshot.Policies, applicationScopedAllowPolicy{secret, policy})
	organization := ""
	for i, a := range before {
		switch {
		case i == 0 && a.Type == "project":
			raw, err = r.client.readProjectPolicy(fresh, r.common, projectPolicyBindings)
		case a.Type == "organization" && i == len(before)-1 && iamUniqueIDPattern.MatchString(a.ID):
			organization = a.ID
			raw, err = r.client.readOrganizationPolicy(fresh, r.common, a.ID, projectPolicyBindings)
		case i > 0 && a.Type == "folder" && iamUniqueIDPattern.MatchString(a.ID):
			raw, err = r.client.readFolderPolicy(fresh, r.common, a.ID, projectPolicyBindings)
		default:
			return fail()
		}
		if err != nil || ctx.Err() != nil {
			return fail()
		}
		policy, err := applicationAllowPolicy(raw)
		if err != nil {
			return fail()
		}
		snapshot.Policies = append(snapshot.Policies, applicationScopedAllowPolicy{a.Type + "s/" + a.ID, policy})
	}
	after, err := r.readApplicationAllowAncestry(ctx)
	if err != nil || !slices.Equal(before, after) {
		return fail()
	}
	names := applicationAllowRoleNames(snapshot.Policies, principals)
	if len(names) > 512 {
		return fail()
	}
	for _, name := range names {
		if _, err := inheritedRoleArguments(r.common, name, organization); err != nil {
			return fail()
		}
	}
	snapshot.Roles, err = r.readApplicationAllowRoles(fresh, names, organization)
	if err != nil {
		return fail()
	}
	after, err = r.readApplicationAllowAncestry(ctx)
	if err != nil || !slices.Equal(before, after) {
		return fail()
	}
	return snapshot, nil
}

// readApplicationAllowRoles reads every named role with at most three
// concurrent official-client reads. Each role is at most 2 MiB and the set at
// most 8 MiB; output follows the sorted input, all workers are joined, and
// any failure discards every partial result.
func (r backupAccessReader) readApplicationAllowRoles(ctx context.Context, names []string, organization string) ([]IAMRoleObservation, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	rows := make([]IAMRoleObservation, len(names))
	jobs := make(chan int)
	var failed atomic.Bool
	var remaining atomic.Int64
	remaining.Store(8 << 20)
	var workers sync.WaitGroup
	for worker := 0; worker < min(3, len(names)); worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					continue
				}
				role, err := r.client.readInheritedRole(ctx, r.common, names[i], organization)
				var canonical []byte
				if err == nil {
					canonical, err = json.Marshal(role)
				}
				if err != nil || role.Name != names[i] || len(canonical) > 2<<20 || remaining.Add(-int64(len(canonical))) < 0 {
					failed.Store(true)
					cancel()
					continue
				}
				rows[i] = role
			}
		}()
	}
dispatch:
	for i := range names {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(jobs)
	workers.Wait()
	if failed.Load() || ctx.Err() != nil {
		return nil, errApplicationSecretState
	}
	return rows, nil
}

// Only complete snapshots created by the reader qualify. A possible matching
// grant returns false so the caller must obtain an authoritative IAM decision.
func (s applicationAllowSnapshot) noGrant(principal, permission string) bool {
	if !iamServiceAccountEmailPattern.MatchString(principal) || !inheritedPermissionPattern.MatchString(permission) || !strings.HasPrefix(permission, "secretmanager.") || len(s.Ancestors) == 0 || len(s.Policies) != len(s.Ancestors)+1 {
		return false
	}
	for _, scoped := range s.Policies {
		for _, binding := range scoped.Policy.Bindings {
			if !applicationAllowBindingMayMatch(binding, []string{principal}) {
				continue
			}
			index := slices.IndexFunc(s.Roles, func(r IAMRoleObservation) bool { return r.Name == binding.Role })
			if index < 0 || len(s.Roles[index].Permissions) == 0 || slices.Contains(s.Roles[index].Permissions, permission) {
				return false
			}
		}
	}
	return true
}

func applicationAllowHasNull(raw []byte) bool {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return true
	}
	var hasNull func(any) bool
	hasNull = func(v any) bool {
		switch x := v.(type) {
		case nil:
			return true
		case map[string]any:
			for _, child := range x {
				if hasNull(child) {
					return true
				}
			}
		case []any:
			for _, child := range x {
				if hasNull(child) {
					return true
				}
			}
		}
		return false
	}
	return hasNull(value)
}
