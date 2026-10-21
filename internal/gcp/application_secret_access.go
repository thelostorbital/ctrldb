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
	fail := func() (ApplicationSecretAccessObservation, error) {
		return ApplicationSecretAccessObservation{}, errApplicationSecretState
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !iamHumanAccountPattern.MatchString(account) {
		return fail()
	}
	r.EnabledVersions = slices.Clone(r.EnabledVersions)
	started := c.clock().UTC()
	if _, _, err := applicationSecretTarget(r, started); err != nil {
		return fail()
	}
	until, previous := started.Add(min(c.evidenceTTL, time.Minute)), started
	ctx, cancel := context.WithTimeout(withFreshReads(ctx), until.Sub(started))
	defer cancel()
	current := func() bool {
		now := c.clock().UTC()
		ok := ctx.Err() == nil && !now.Before(previous) && now.Before(until)
		previous = now
		return ok
	}
	before, err := c.ObserveApplicationSecretState(ctx, account, r)
	if err != nil || !current() || before.observedAt.Before(started) {
		return fail()
	}
	if before.validUntil.Before(until) {
		until = before.validUntil
	}
	var wire struct {
		ProjectNumber string `json:"projectNumber"`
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
	var decisions []backupAccessDecision
	for round := 0; round < 2; round++ {
		var next []backupAccessDecision
		for offset := 0; offset < len(probes); offset += 16 {
			if !current() {
				return fail()
			}
			rows, err := reader.readDecisions(ctx, probes[offset:min(offset+16, len(probes))])
			if err != nil || !current() {
				return fail()
			}
			next = append(next, rows...)
		}
		if round > 0 && !slices.Equal(decisions, next) {
			return fail()
		}
		decisions = next
	}
	afterFloor := previous
	after, err := c.ObserveApplicationSecretState(ctx, account, r)
	if err != nil || !current() || after.observedAt.Before(afterFloor) || before.StateSHA256() != after.StateSHA256() || !before.FreshAt(previous) || !after.FreshAt(previous) {
		return fail()
	}
	var final struct {
		ProjectNumber string `json:"projectNumber"`
	}
	if json.Unmarshal(after.JSON(), &final) != nil || final != wire {
		return fail()
	}
	data, err := json.Marshal(struct {
		Schema                        string                 `json:"schema"`
		Metadata                      json.RawMessage        `json:"metadata"`
		MetadataSHA256                string                 `json:"metadataSHA256"`
		Probes                        []backupAccessProbe    `json:"probes"`
		Decisions                     []backupAccessDecision `json:"decisions"`
		ObservedAt                    time.Time              `json:"observedAt"`
		ValidUntil                    time.Time              `json:"validUntil"`
		AllPrincipalsExcluded         bool                   `json:"allPrincipalsExcluded"`
		PrincipalIncarnationsVerified bool                   `json:"principalIncarnationsVerified"`
		MutationAuthorized            bool                   `json:"mutationAuthorized"`
	}{"ApplicationSecretAccessV1", before.JSON(), before.SHA256(), probes, decisions, started, until, false, false, false})
	if err != nil || !current() {
		return fail()
	}
	return ApplicationSecretAccessObservation{data, backupHash(data), before, started, until}, nil
}
