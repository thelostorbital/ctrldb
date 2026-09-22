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

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

// Pre-write policy evaluation covers existing Secret resources only. It cannot
// prove future-version access, token usability, recovery, or mutation approval.
type escrowWriteAccessObservation struct {
	data                                 []byte
	digest, account, configurationSHA256 string
	observedAt, validUntil               time.Time
}

func (o escrowWriteAccessObservation) matches(account string, desired host.EscrowConfiguration, now time.Time) bool {
	return len(o.data) > 0 && backupHash(o.data) == o.digest && o.account == account && desired.SHA256() != "" && desired.SHA256() == o.configurationSHA256 && !now.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}
func escrowWriteAccessProbes(desired host.EscrowConfiguration, number string) ([]backupAccessProbe, error) {
	if desired.SHA256() == "" || !iamUniqueIDPattern.MatchString(number) {
		return nil, errEscrowAccess
	}
	var probes []backupAccessProbe
	for _, target := range desired.Secrets() {
		parts := strings.Split(target.Name, "/")
		if len(parts) != 4 {
			return nil, errEscrowAccess
		}
		parent := "projects/" + number + "/secrets/" + parts[3]
		for _, permission := range []string{"secretmanager.versions.add", "secretmanager.secrets.delete", "secretmanager.secrets.update", "secretmanager.secrets.setIamPolicy", "secretmanager.secrets.rotate"} {
			expectation := backupAccessNoGrant
			if permission == "secretmanager.versions.add" {
				expectation = backupAccessGranted
			}
			probes = append(probes, backupAccessProbe{IAMProbe{StepID: target.Key, Principal: desired.WriterServiceAccount(), Permission: permission, FullResourceName: "//secretmanager.googleapis.com/" + parent, ResourceName: parent, ResourceType: "secretmanager.googleapis.com/Secret", ResourceService: "secretmanager.googleapis.com"}, expectation})
		}
	}
	if len(probes) != 20 {
		return nil, errEscrowAccess
	}
	return probes, nil
}
func escrowSinkRows(o EscrowSinkObservation) ([]escrowSinkMetadata, error) {
	var wire struct{ Secrets []escrowSinkMetadata }
	if len(o.data) == 0 || backupHash(o.data) != o.digest || json.Unmarshal(o.data, &wire) != nil || len(wire.Secrets) != 4 {
		return nil, errEscrowAccess
	}
	return wire.Secrets, nil
}
func (c *ReadClient) observeEscrowWriteAccess(ctx context.Context, account string, configuration config.ProvisioningConfiguration, expected []EscrowSinkIdentity, sinks EscrowSinkObservation, direct EscrowResourceIAMObservation) (escrowWriteAccessObservation, error) {
	fail := func() (escrowWriteAccessObservation, error) { return escrowWriteAccessObservation{}, errEscrowAccess }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	desired, err := host.RenderProvisionedEscrow(configuration)
	started := c.clock().UTC()
	if err != nil || !accountPattern.MatchString(account) || !sinks.Matches(account, desired, started) || !direct.Matches(account, desired, started) {
		return fail()
	}
	prior, err := escrowSinkRows(sinks)
	if err != nil {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	for _, at := range []time.Time{sinks.validUntil, direct.validUntil} {
		if at.Before(until) {
			until = at
		}
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: configuration.Project()})
	if err != nil {
		return fail()
	}
	probes, err := escrowWriteAccessProbes(desired, common.projectNumber)
	if err != nil {
		return fail()
	}
	type row struct {
		Probe    backupAccessProbe
		Decision backupAccessDecision
	}
	rows := make([]row, 0, len(probes))
	access, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return fail()
	}
	for _, probe := range probes {
		if ctx.Err() != nil {
			return fail()
		}
		decision, err := access.readDecision(ctx, probe)
		if err != nil {
			return fail()
		}
		rows = append(rows, row{probe, decision})
	}
	after, err := c.ObserveEscrowSinks(ctx, account, configuration, append([]EscrowSinkIdentity(nil), expected...))
	if err != nil {
		return fail()
	}
	current, err := escrowSinkRows(after)
	if err != nil || !slices.Equal(prior, current) {
		return fail()
	}
	// Re-read the closed direct role/policy after evaluation; unknown grants or
	// replaced roles must not be hidden by an earlier valid observation.
	checked, err := c.ObserveEscrowResourceIAM(ctx, account, configuration, after)
	if err != nil {
		return fail()
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) || !now.Before(until) || !sinks.Matches(account, desired, now) || !direct.Matches(account, desired, now) || !after.Matches(account, desired, now) || !checked.Matches(account, desired, now) {
		return fail()
	}
	data, err := json.Marshal(struct {
		Schema, Account, ConfigurationSHA256            string
		Sinks, BeforeIAM, AfterIAM                      json.RawMessage
		Rows                                            []row
		ObservedAt, ValidUntil                          time.Time
		FutureVersionAccessVerified, MutationAuthorized bool
	}{"EscrowWriteAccessV1", account, desired.SHA256(), bytes.Clone(after.data), bytes.Clone(direct.data), bytes.Clone(checked.data), rows, started, until, false, false})
	if err != nil {
		return fail()
	}
	return escrowWriteAccessObservation{data, backupHash(data), account, desired.SHA256(), started, until}, nil
}
