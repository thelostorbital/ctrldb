// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// ApplicationSecretAccessObservation evaluates the configured host writer and
// this profile's readers on the exact enabled versions. It is not all-principal
// exclusion, service-account incarnation proof, a token access test or rotation
// authority. No secret payload is read and no permission is exercised by mutation.
type ApplicationSecretAccessObservation struct {
	data                   []byte
	digest                 string
	metadata               ApplicationSecretStateObservation
	observedAt, validUntil time.Time
}

// A no-allow proof does not fabricate a deny or PAB evaluation. Positive and
// unresolved negative tuples retain the full authoritative Troubleshooter result.
type applicationSecretAccessDecision struct {
	Method              string                `json:"method"`
	AllowSnapshotSHA256 string                `json:"allowSnapshotSHA256,omitempty"`
	Troubleshooter      *backupAccessDecision `json:"troubleshooter,omitempty"`
}

func (o ApplicationSecretAccessObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o ApplicationSecretAccessObservation) SHA256() string { return o.digest }
func (o ApplicationSecretAccessObservation) FreshAt(now time.Time) bool {
	return len(o.data) > 0 && backupHash(o.data) == o.digest && o.metadata.FreshAt(now) && !now.Before(o.observedAt) && now.Before(o.validUntil)
}
func (o ApplicationSecretAccessObservation) MatchesRotationReview(review hostoperation.ApplicationRotationReview, now time.Time) bool {
	return o.FreshAt(now) && o.metadata.MatchesRotationReview(review, now)
}

func applicationSecretAccessProbes(r ApplicationSecretStateRequest, number string, now time.Time) ([]backupAccessProbe, error) {
	desired, profile, err := applicationSecretTarget(r, now)
	if err != nil || !iamUniqueIDPattern.MatchString(number) {
		return nil, errApplicationSecretState
	}
	versions := make([]string, 0, len(r.EnabledVersions))
	for _, claim := range r.EnabledVersions {
		_, version, ok := escrowVersionIdentity(claim.Version, profile.Secret, number)
		if !ok || slices.Contains(versions, version) {
			return nil, errApplicationSecretState
		}
		versions = append(versions, version)
	}
	slices.Sort(versions)
	parent := strings.Split(versions[0], "/versions/")[0]
	principals := []string{desired.Writer()}
	for _, member := range profile.Readers {
		principal := strings.TrimPrefix(member, "serviceAccount:")
		if !iamServiceAccountEmailPattern.MatchString(principal) || slices.Contains(principals, principal) {
			return nil, errApplicationSecretState
		}
		principals = append(principals, principal)
	}
	var probes []backupAccessProbe
	for i, principal := range principals {
		add := func(permission, name, kind string, granted bool) {
			expect := backupAccessNoGrant
			if granted {
				expect = backupAccessGranted
			}
			probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: "application-secret-" + profile.Name, Principal: principal, Permission: permission, FullResourceName: "//secretmanager.googleapis.com/" + parent, ResourceName: name, ResourceType: "secretmanager.googleapis.com/" + kind, ResourceService: "secretmanager.googleapis.com"}, Expectation: expect})
		}
		add("secretmanager.versions.add", parent, "Secret", i == 0)
		for _, permission := range []string{"secretmanager.secrets.delete", "secretmanager.secrets.update", "secretmanager.secrets.setIamPolicy", "secretmanager.secrets.rotate"} {
			add(permission, parent, "Secret", false)
		}
		for _, version := range versions {
			add("secretmanager.versions.access", version, "SecretVersion", i != 0)
			for _, permission := range []string{"secretmanager.versions.destroy", "secretmanager.versions.disable", "secretmanager.versions.enable"} {
				add(permission, version, "SecretVersion", false)
			}
		}
	}
	return probes, nil
}

// ObserveApplicationSecretAccess brackets two complete effective-permission
// evaluations with fresh full secret/role/version observations. All reads bypass
// operation caches, and later observations cannot extend the original deadline.
func (c *ReadClient) ObserveApplicationSecretAccess(ctx context.Context, account string, r ApplicationSecretStateRequest) (ApplicationSecretAccessObservation, error) {
	return c.observeApplicationSecretAccess(ctx, account, r, time.Minute)
}

func (c *ReadClient) observeApplicationSecretAccess(ctx context.Context, account string, r ApplicationSecretStateRequest, window time.Duration) (ApplicationSecretAccessObservation, error) {
	fail := func() (ApplicationSecretAccessObservation, error) {
		return ApplicationSecretAccessObservation{}, errApplicationSecretState
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || window <= 0 || ctx == nil || ctx.Err() != nil || !iamHumanAccountPattern.MatchString(account) {
		return fail()
	}
	r.EnabledVersions = slices.Clone(r.EnabledVersions)
	started := c.clock().UTC()
	if _, _, err := applicationSecretTarget(r, started); err != nil {
		return fail()
	}
	until, previous := started.Add(min(c.evidenceTTL, window)), started
	ctx, cancel := context.WithTimeout(withFreshReads(ctx), until.Sub(started))
	defer cancel()
	current := func() bool {
		now := c.clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return ok
	}
	before, err := c.observeApplicationSecretState(ctx, account, r, window)
	if err != nil || !current() || before.observedAt.Before(started) {
		return fail()
	}
	if before.validUntil.Before(until) {
		until = before.validUntil
	}
	var wire struct {
		ProjectNumber string                 `json:"projectNumber"`
		State         applicationSecretState `json:"state"`
	}
	if json.Unmarshal(before.JSON(), &wire) != nil {
		return fail()
	}
	probes, err := applicationSecretAccessProbes(r, wire.ProjectNumber, started)
	if err != nil {
		return fail()
	}
	reader, err := c.prepareBackupAccessReader(ctx, commandContext{account: account, project: r.Configuration.Project(), projectNumber: wire.ProjectNumber})
	if err != nil || !current() {
		return fail()
	}
	principals := []string{}
	for _, probe := range probes {
		if !slices.Contains(principals, probe.Probe.Principal) {
			principals = append(principals, probe.Probe.Principal)
		}
	}
	secret := strings.TrimPrefix(probes[0].Probe.FullResourceName, "//secretmanager.googleapis.com/")
	var decisions []applicationSecretAccessDecision
	var allowSnapshot, decisionSnapshot []byte
	for round := 0; round < 2; round++ {
		snapshot, err := reader.readApplicationAllowSnapshot(ctx, secret, principals)
		if err != nil || !current() {
			return fail()
		}
		direct, err := json.Marshal(snapshot.Policies[0].Policy)
		if err != nil || backupHash(direct) != wire.State.PolicySHA256 {
			return fail()
		}
		writerBinding := slices.IndexFunc(snapshot.Policies[0].Policy.Bindings, func(b iamPolicyBinding) bool {
			return slices.Contains(b.Members, "serviceAccount:"+principals[0])
		})
		if writerBinding < 0 {
			return fail()
		}
		writerRole := snapshot.Policies[0].Policy.Bindings[writerBinding].Role
		writer := slices.IndexFunc(snapshot.Roles, func(role IAMRoleObservation) bool { return role.Name == writerRole })
		if writer < 0 {
			return fail()
		}
		writerJSON, err := json.Marshal(snapshot.Roles[writer])
		if err != nil || backupHash(writerJSON) != wire.State.RoleSHA256 {
			return fail()
		}
		nextSnapshot, err := json.Marshal(snapshot)
		if err != nil || (round > 0 && !bytes.Equal(allowSnapshot, nextSnapshot)) {
			return fail()
		}
		allowSnapshot = nextSnapshot
		next := make([]applicationSecretAccessDecision, len(probes))
		var unresolved []backupAccessProbe
		var unresolvedIndices []int
		for i, probe := range probes {
			if probe.Expectation == backupAccessNoGrant && snapshot.noGrant(probe.Probe.Principal, probe.Probe.Permission) {
				next[i] = applicationSecretAccessDecision{Method: "allow-policy-no-grant", AllowSnapshotSHA256: backupHash(allowSnapshot)}
			} else {
				unresolved = append(unresolved, probe)
				unresolvedIndices = append(unresolvedIndices, i)
			}
		}
		for offset := 0; offset < len(unresolved); offset += 16 {
			if !current() {
				return fail()
			}
			rows, err := reader.readDecisions(ctx, unresolved[offset:min(offset+16, len(unresolved))])
			if err != nil || !current() {
				return fail()
			}
			for i := range rows {
				decision := rows[i]
				next[unresolvedIndices[offset+i]] = applicationSecretAccessDecision{Method: "troubleshooter", Troubleshooter: &decision}
			}
		}
		nextJSON, err := json.Marshal(next)
		if err != nil || (round > 0 && !bytes.Equal(decisionSnapshot, nextJSON)) {
			return fail()
		}
		decisions = next
		decisionSnapshot = nextJSON
	}
	afterFloor := previous
	after, err := c.observeApplicationSecretState(ctx, account, r, window)
	if err != nil || !current() || after.observedAt.Before(afterFloor) || before.StateSHA256() != after.StateSHA256() || !before.FreshAt(previous) || !after.FreshAt(previous) {
		return fail()
	}
	var final struct {
		ProjectNumber string `json:"projectNumber"`
	}
	if json.Unmarshal(after.JSON(), &final) != nil || final.ProjectNumber != wire.ProjectNumber {
		return fail()
	}
	data, err := json.Marshal(struct {
		Schema                        string                            `json:"schema"`
		Metadata                      json.RawMessage                   `json:"metadata"`
		MetadataSHA256                string                            `json:"metadataSHA256"`
		Probes                        []backupAccessProbe               `json:"probes"`
		Decisions                     []applicationSecretAccessDecision `json:"decisions"`
		AllowSnapshot                 json.RawMessage                   `json:"allowSnapshot"`
		ObservedAt                    time.Time                         `json:"observedAt"`
		ValidUntil                    time.Time                         `json:"validUntil"`
		AllPrincipalsExcluded         bool                              `json:"allPrincipalsExcluded"`
		PrincipalIncarnationsVerified bool                              `json:"principalIncarnationsVerified"`
		MutationAuthorized            bool                              `json:"mutationAuthorized"`
	}{"ApplicationSecretAccessV2", before.JSON(), before.SHA256(), probes, decisions, allowSnapshot, started, until, false, false, false})
	if err != nil || !current() {
		return fail()
	}
	return ApplicationSecretAccessObservation{data, backupHash(data), before, started, until}, nil
}
