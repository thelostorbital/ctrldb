// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

var errEscrowAccess = errors.New("escrow host permission evaluation unavailable or unsafe")

// EscrowHostAccessObservation is a post-write policy evaluation for the exact
// receipt versions. It is not pre-write authorization, all-reader exclusion,
// proof for other versions, service-account incarnation proof, or a live token
// access test. It never reads payloads or attempts destructive operations.
type EscrowHostAccessObservation struct {
	data   []byte
	digest string
}

func (o EscrowHostAccessObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o EscrowHostAccessObservation) SHA256() string { return o.digest }

func escrowHostAccessProbes(desired host.EscrowConfiguration, number string, versions []EscrowVersionClaim) ([]backupAccessProbe, error) {
	if desired.SHA256() == "" || !iamUniqueIDPattern.MatchString(number) || len(versions) != 4 {
		return nil, errEscrowAccess
	}
	claims := map[string]EscrowVersionClaim{}
	for _, v := range versions {
		if _, ok := claims[v.Key]; ok || !iamSHA256Pattern.MatchString(v.HostReportedSHA256) {
			return nil, errEscrowAccess
		}
		claims[v.Key] = v
	}
	var probes []backupAccessProbe
	for _, target := range desired.Secrets() {
		claim, ok := claims[target.Key]
		if !ok {
			return nil, errEscrowAccess
		}
		_, version, ok := escrowVersionIdentity(claim.Version, target.Name, number)
		if !ok {
			return nil, errEscrowAccess
		}
		parent := strings.Split(version, "/versions/")[0]
		add := func(permission, name, kind string, expectation backupAccessExpectation) {
			probes = append(probes, backupAccessProbe{IAMProbe{StepID: target.Key, Principal: desired.WriterServiceAccount(), Permission: permission, FullResourceName: "//secretmanager.googleapis.com/" + parent, ResourceName: name, ResourceType: "secretmanager.googleapis.com/" + kind, ResourceService: "secretmanager.googleapis.com"}, expectation})
		}
		add("secretmanager.versions.add", parent, "Secret", backupAccessGranted)
		for _, p := range []string{"secretmanager.secrets.delete", "secretmanager.secrets.update", "secretmanager.secrets.setIamPolicy", "secretmanager.secrets.rotate"} {
			add(p, parent, "Secret", backupAccessNoGrant)
		}
		for _, p := range []string{"secretmanager.versions.access", "secretmanager.versions.destroy", "secretmanager.versions.disable", "secretmanager.versions.enable"} {
			add(p, version, "SecretVersion", backupAccessNoGrant)
		}
	}
	return probes, nil
}

func escrowObservedVersions(o EscrowVersionObservation) ([]escrowVersionMetadata, error) {
	var wire struct {
		Versions []escrowVersionMetadata `json:"versions"`
	}
	if len(o.data) == 0 || backupHash(o.data) != o.digest || json.Unmarshal(o.data, &wire) != nil || len(wire.Versions) != 4 {
		return nil, errEscrowAccess
	}
	return wire.Versions, nil
}

// ObserveEscrowHostAccess derives every tuple, evaluates it through the pinned
// SDK boundary, and brackets evaluations with complete version-history reads.
// Direct resource IAM evidence must remain fresh throughout. A partial/unknown
// evaluation or permission error never becomes evidence of denied access.
func (c *ReadClient) ObserveEscrowHostAccess(ctx context.Context, account string, r EscrowVersionRequest, resourceIAM EscrowResourceIAMObservation) (EscrowHostAccessObservation, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return EscrowHostAccessObservation{}, errEscrowAccess
	}
	desired, err := host.RenderProvisionedEscrow(r.Configuration)
	started := c.clock().UTC()
	if err != nil || !accountPattern.MatchString(account) || !resourceIAM.Matches(account, desired, started) {
		return EscrowHostAccessObservation{}, errEscrowAccess
	}
	until := started.Add(c.evidenceTTL)
	if resourceIAM.validUntil.Before(until) {
		until = resourceIAM.validUntil
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	before, err := c.ObserveEscrowVersions(ctx, account, r)
	if err != nil {
		return EscrowHostAccessObservation{}, err
	}
	prior, err := escrowObservedVersions(before)
	if err != nil {
		return EscrowHostAccessObservation{}, err
	}
	// Metadata identities have already been checked against a fresh verified
	// project-number mapping by ObserveEscrowVersions.
	number := strings.Split(prior[0].Version, "/")[1]
	probes, err := escrowHostAccessProbes(desired, number, r.Versions)
	if err != nil {
		return EscrowHostAccessObservation{}, err
	}
	type row struct {
		Probe    backupAccessProbe
		Decision backupAccessDecision
	}
	rows := make([]row, 0, len(probes))
	common := commandContext{account: account, project: r.Configuration.Project(), projectNumber: number}
	access, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return EscrowHostAccessObservation{}, errEscrowAccess
	}
	for _, probe := range probes {
		if ctx.Err() != nil {
			return EscrowHostAccessObservation{}, errEscrowAccess
		}
		decision, err := access.readDecision(ctx, probe)
		if err != nil {
			return EscrowHostAccessObservation{}, errEscrowAccess
		}
		rows = append(rows, row{probe, decision})
	}
	after, err := c.ObserveEscrowVersions(ctx, account, r)
	if err != nil {
		return EscrowHostAccessObservation{}, err
	}
	current, err := escrowObservedVersions(after)
	now := c.clock().UTC()
	if err != nil || !slices.Equal(prior, current) || ctx.Err() != nil || now.Before(started) || !now.Before(until) || !resourceIAM.Matches(account, desired, now) {
		return EscrowHostAccessObservation{}, errEscrowAccess
	}
	data, err := json.Marshal(struct {
		Schema, Account, ConfigurationSHA256, ResourceIAMSHA256      string
		Versions                                                     []escrowVersionMetadata
		Rows                                                         []row
		ObservedAt, ValidUntil                                       time.Time
		AllReadersExcluded, HostIdentityVerified, MutationAuthorized bool
	}{"EscrowHostAccessV1", account, desired.SHA256(), resourceIAM.SHA256(), current, rows, started, until, false, false, false})
	if err != nil {
		return EscrowHostAccessObservation{}, errEscrowAccess
	}
	return EscrowHostAccessObservation{data, backupHash(data)}, nil
}
