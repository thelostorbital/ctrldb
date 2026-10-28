// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

var errEscrowInheritance = errors.New("inherited escrow grants unavailable, incomplete or changed")

type escrowInheritedRole struct {
	Name, SHA256 string
	Reader       bool
}
type escrowInheritanceSnapshot struct {
	Ancestors    []backupAuditAncestor
	PolicySHA256 []string
	Roles        []escrowInheritedRole
	readerGrants []escrowInheritedGrant `json:"-"`
}

type escrowInheritedGrant struct {
	Scope, Role, Member string
	Conditional         bool
}

type escrowScopedBinding struct {
	scope   string
	binding iamPolicyBinding
}

// EscrowInheritanceObservation detects inherited allow grants for secret payload
// access. A conditional reader grant is conservatively reported even if it might
// not currently apply. Deny policies are not evaluated here. NoReaderGrants means
// absence of inherited reader allow bindings, not direct-policy safety, effective
// access denial, immunity to policy changes, or permission to transmit a secret.
type EscrowInheritanceObservation struct {
	data                                 []byte
	digest, account, configurationSHA256 string
	observedAt, validUntil               time.Time
	noReaderGrants                       bool
	readerGrants                         []escrowInheritedGrant
}

func (o EscrowInheritanceObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o EscrowInheritanceObservation) SHA256() string { return o.digest }
func (o EscrowInheritanceObservation) NoReaderGrants(account string, desired host.EscrowConfiguration, now time.Time) bool {
	return o.noReaderGrants && o.Matches(account, desired, now)
}

// TrustedReadersCovered requires an exact match between every inherited
// payload-reader grant and the manifest's explicit project-level trust list.
// Conditional and ancestor grants never qualify. This is not effective-access
// proof or permission to transmit a secret.
func (o EscrowInheritanceObservation) TrustedReadersCovered(account string, desired host.EscrowConfiguration, now time.Time) bool {
	return o.Matches(account, desired, now) && o.noReaderGrants == (len(o.readerGrants) == 0) && trustedReaderGrantsCovered(o.readerGrants, desired.TrustedProjectReaders())
}

func trustedReaderGrantsCovered(observed []escrowInheritedGrant, expected []host.TrustedProjectReader) bool {
	if len(expected) != len(observed) {
		return false
	}
	for i, grant := range observed {
		if grant.Scope != "project" || grant.Conditional || grant.Role != expected[i].Role || grant.Member != expected[i].Member {
			return false
		}
	}
	return true
}

// BlockingRoles names the inherited roles with secret payload read access.
// It exposes no principal names and grants no authority to change IAM.
func (o EscrowInheritanceObservation) BlockingRoles(account string, desired host.EscrowConfiguration, now time.Time) []string {
	if !o.Matches(account, desired, now) {
		return nil
	}
	var document struct {
		Snapshot escrowInheritanceSnapshot
	}
	if json.Unmarshal(o.data, &document) != nil {
		return nil
	}
	roles := make([]string, 0)
	for _, role := range document.Snapshot.Roles {
		if role.Reader {
			roles = append(roles, role.Name)
		}
	}
	return roles
}

// Matches checks diagnostic scope and freshness even when reader grants exist.
// Matching diagnostics never imply reader exclusion or mutation authority.
func (o EscrowInheritanceObservation) Matches(account string, desired host.EscrowConfiguration, now time.Time) bool {
	return len(o.data) > 0 && backupHash(o.data) == o.digest && o.account == account && desired.SHA256() != "" && desired.SHA256() == o.configurationSHA256 && !now.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

func (c *ReadClient) readEscrowInheritance(ctx context.Context, common commandContext) (escrowInheritanceSnapshot, error) {
	invalid := escrowInheritanceSnapshot{}
	ancestry := func() ([]backupAuditAncestor, error) {
		return c.readProjectAncestry(ctx, common, "EscrowIAMAncestry")
	}
	before, err := ancestry()
	if err != nil {
		return invalid, err
	}
	snapshot := escrowInheritanceSnapshot{Ancestors: before, PolicySHA256: []string{}, Roles: []escrowInheritedRole{}}
	roleNames := map[string]bool{}
	bindings := make([]escrowScopedBinding, 0)
	organization := ""
	for _, a := range before {
		args := []string{"projects", "get-iam-policy", common.project}
		switch a.Type {
		case "folder":
			args = []string{"resource-manager", "folders", "get-iam-policy", a.ID}
		case "organization":
			args = []string{"organizations", "get-iam-policy", a.ID}
			organization = a.ID
		}
		// Audit configs are independently verified by the audit observer. Include
		// complete bindings, including conditions, and the policy revision here.
		args = append(args, "--format=json(bindings,etag,version)")
		var raw []byte
		switch a.Type {
		case "project":
			raw, err = c.readProjectPolicy(ctx, common, projectPolicyBindings)
		case "organization":
			raw, err = c.readOrganizationPolicy(ctx, common, a.ID, projectPolicyBindings)
		default:
			raw, err = c.run(ctx, "EscrowInheritedPolicy", globalArguments(common, args...))
		}
		if err != nil {
			return invalid, err
		}
		if !backupAuditExactJSON(raw, "bindings role members condition expression title description etag version") {
			return invalid, errEscrowInheritance
		}
		policy, err := iamParsePolicy(raw)
		if err != nil {
			return invalid, errEscrowInheritance
		}
		if len(policy.Bindings) > 2000 {
			return invalid, errEscrowInheritance
		}
		canonical, err := json.Marshal(policy)
		if err != nil {
			return invalid, errEscrowInheritance
		}
		snapshot.PolicySHA256 = append(snapshot.PolicySHA256, backupHash(canonical))
		for _, binding := range policy.Bindings {
			roleNames[binding.Role] = true
			bindings = append(bindings, escrowScopedBinding{a.Type, binding})
		}
	}
	if len(roleNames) > 512 {
		return invalid, errEscrowInheritance
	}
	names := make([]string, 0, len(roleNames))
	for name := range roleNames {
		names = append(names, name)
	}
	sort.Strings(names)
	snapshot.Roles, err = c.readEscrowInheritedRoles(ctx, common, names, organization)
	if err != nil {
		return invalid, err
	}
	readerRoles := map[string]bool{}
	for _, role := range snapshot.Roles {
		readerRoles[role.Name] = role.Reader
	}
	for _, scoped := range bindings {
		if !readerRoles[scoped.binding.Role] {
			continue
		}
		for _, member := range scoped.binding.Members {
			snapshot.readerGrants = append(snapshot.readerGrants, escrowInheritedGrant{scoped.scope, scoped.binding.Role, member, scoped.binding.Condition != nil})
		}
	}
	sort.Slice(snapshot.readerGrants, func(i, j int) bool {
		a, b := snapshot.readerGrants[i], snapshot.readerGrants[j]
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		if a.Role != b.Role {
			return a.Role < b.Role
		}
		if a.Member != b.Member {
			return a.Member < b.Member
		}
		return !a.Conditional && b.Conditional
	})

	after, err := ancestry()
	if err != nil || !slices.Equal(before, after) {
		return invalid, errEscrowInheritance
	}
	return snapshot, nil
}

// ObserveEscrowInheritance reads every ancestor policy and every referenced role
// twice, with ancestry checks around each complete snapshot. Errors at any scope
// return no evidence. Results with reader grants are diagnostic, never clearance.
func (c *ReadClient) ObserveEscrowInheritance(ctx context.Context, account string, configuration config.ProvisioningConfiguration) (EscrowInheritanceObservation, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return EscrowInheritanceObservation{}, errEscrowInheritance
	}
	desired, err := host.RenderProvisionedEscrow(configuration)
	if err != nil {
		return EscrowInheritanceObservation{}, errEscrowInheritance
	}
	started := c.clock().UTC()
	if started.IsZero() {
		return EscrowInheritanceObservation{}, errEscrowInheritance
	}
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: configuration.Project()})
	if err != nil {
		return EscrowInheritanceObservation{}, err
	}
	var first []byte
	var snapshot escrowInheritanceSnapshot
	for pass := 0; pass < 2; pass++ {
		snapshot, err = c.readEscrowInheritance(ctx, common)
		if err != nil {
			return EscrowInheritanceObservation{}, err
		}
		raw, err := json.Marshal(snapshot)
		if err != nil || (pass > 0 && !bytes.Equal(raw, first)) {
			return EscrowInheritanceObservation{}, errEscrowInheritance
		}
		first = raw
	}
	now := c.clock().UTC()
	until := started.Add(c.evidenceTTL)
	if ctx.Err() != nil || now.Before(started) || !now.Before(until) {
		return EscrowInheritanceObservation{}, errEscrowInheritance
	}
	noReaders := len(snapshot.readerGrants) == 0
	covered := trustedReaderGrantsCovered(snapshot.readerGrants, desired.TrustedProjectReaders())
	data, err := json.Marshal(struct {
		Schema, Account, ConfigurationSHA256                  string
		Snapshot                                              escrowInheritanceSnapshot
		ObservedAt, ValidUntil                                time.Time
		NoInheritedReaderGrants, TrustedProjectReadersCovered bool
		EffectiveDenialVerified, MutationAuthorized           bool
	}{"EscrowInheritanceV2", account, desired.SHA256(), snapshot, started, until, noReaders, covered, false, false})
	if err != nil {
		return EscrowInheritanceObservation{}, errEscrowInheritance
	}
	return EscrowInheritanceObservation{data: data, digest: backupHash(data), account: account, configurationSHA256: desired.SHA256(), observedAt: started, validUntil: until, noReaderGrants: noReaders, readerGrants: append([]escrowInheritedGrant(nil), snapshot.readerGrants...)}, nil
}

// At most three SDK processes run concurrently. Output order follows the sorted
// input, all workers are joined, and any partial/error result is discarded.
func (c *ReadClient) readEscrowInheritedRoles(ctx context.Context, common commandContext, names []string, organization string) ([]escrowInheritedRole, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	rows := make([]escrowInheritedRole, len(names))
	jobs := make(chan int)
	failures := make(chan error, 1)
	var workers sync.WaitGroup
	for worker := 0; worker < 3; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				role, err := c.readInheritedRole(ctx, common, names[i], organization)
				var canonical []byte
				if err == nil {
					canonical, err = json.Marshal(role)
				}
				if err != nil {
					select {
					case failures <- err:
					default:
					}
					cancel()
					return
				}
				rows[i] = escrowInheritedRole{names[i], backupHash(canonical), slices.Contains(role.Permissions, "secretmanager.versions.access")}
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
	select {
	case err := <-failures:
		return nil, err
	default:
	}
	if ctx.Err() != nil {
		return nil, errEscrowInheritance
	}
	return rows, nil
}
