// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

var errEscrowIAM = errors.New("escrow resource IAM unavailable, changed or overprivileged")

// EscrowResourceIAMObservation proves only direct secret policies and the exact
// custom role. Inherited access, principal incarnation, deny policies, audit
// coverage and effective permission checks remain required before issuance.
type EscrowResourceIAMObservation struct {
	data                                 []byte
	digest, account, configurationSHA256 string
	observedAt, validUntil               time.Time
}

func (o EscrowResourceIAMObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o EscrowResourceIAMObservation) SHA256() string { return o.digest }
func (o EscrowResourceIAMObservation) Matches(account string, desired host.EscrowConfiguration, now time.Time) bool {
	return len(o.data) > 0 && backupHash(o.data) == o.digest && account == o.account && desired.SHA256() != "" && desired.SHA256() == o.configurationSHA256 && !now.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

// ObserveEscrowResourceIAM brackets all four policy reads with repeated exact
// role observations. It consumes fresh sink evidence without refreshing its
// lifetime. No IAM modification or secret payload operation is exposed.
func (client *ReadClient) ObserveEscrowResourceIAM(ctx context.Context, account string, c config.ProvisioningConfiguration, sinks EscrowSinkObservation) (EscrowResourceIAMObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return EscrowResourceIAMObservation{}, errEscrowIAM
	}
	desired, err := host.RenderProvisionedEscrow(c)
	definition, roleErr := IAMEscrowWriterRole(c.Environment())
	started := client.clock().UTC()
	if err != nil || roleErr != nil || definition.ID != desired.RoleID() || !sinks.Matches(account, desired, started) {
		return EscrowResourceIAMObservation{}, errEscrowIAM
	}
	until := started.Add(client.evidenceTTL)
	if sinks.validUntil.Before(until) {
		until = sinks.validUntil
	}
	ctx, cancel := context.WithDeadline(withFreshReads(ctx), time.Now().Add(until.Sub(started)))
	defer cancel()
	common, _, err := client.readIdentity(ctx, commandContext{account: account, project: c.Project()})
	if err != nil {
		return EscrowResourceIAMObservation{}, err
	}
	var originalRole string
	policies := make([]string, 4)
	for round := 0; round < 2; round++ {
		raw, err := client.readEscrowWriterRole(ctx, common, desired.RoleID())
		if err != nil {
			return EscrowResourceIAMObservation{}, err
		}
		role, err := parseEscrowRole(raw, c.Project(), definition)
		if err != nil || (round > 0 && role != originalRole) {
			return EscrowResourceIAMObservation{}, errEscrowIAM
		}
		originalRole = role
		for i, target := range desired.Secrets() {
			if ctx.Err() != nil {
				return EscrowResourceIAMObservation{}, errEscrowIAM
			}
			name := strings.TrimPrefix(target.Name, "projects/"+c.Project()+"/secrets/")
			raw, err := client.run(ctx, "EscrowSecretIAM", globalArguments(common, "secrets", "get-iam-policy", name, "--format=json"))
			if err != nil {
				return EscrowResourceIAMObservation{}, err
			}
			policy, err := parseEscrowPolicy(raw, IAMCustomRoleName(c.Project(), desired.RoleID()), desired.WriterServiceAccount())
			if err != nil || (round > 0 && policy != policies[i]) {
				return EscrowResourceIAMObservation{}, errEscrowIAM
			}
			policies[i] = policy
		}
	}
	// Close the final policy reads with another role read: no policy may be
	// paired with a role definition that changed during that read interval.
	raw, err := client.readEscrowWriterRole(ctx, common, desired.RoleID())
	if err != nil {
		return EscrowResourceIAMObservation{}, err
	}
	role, err := parseEscrowRole(raw, c.Project(), definition)
	now := client.clock().UTC()
	if err != nil || role != originalRole || ctx.Err() != nil || now.Before(started) || !now.Before(until) || !sinks.Matches(account, desired, now) {
		return EscrowResourceIAMObservation{}, errEscrowIAM
	}
	data, err := json.Marshal(struct {
		Schema, Account, ConfigurationSHA256, SinkSHA256, RoleSHA256 string
		PolicySHA256                                                 []string
		ObservedAt, ValidUntil                                       time.Time
		EffectivePermissionsVerified, InheritedAccessVerified        bool
	}{"EscrowResourceIAMV1", account, desired.SHA256(), sinks.SHA256(), originalRole, policies, started, until, false, false})
	if err != nil {
		return EscrowResourceIAMObservation{}, errEscrowIAM
	}
	return EscrowResourceIAMObservation{data, backupHash(data), account, desired.SHA256(), started, until}, nil
}

func (client *ReadClient) readEscrowWriterRole(ctx context.Context, common commandContext, roleID string) ([]byte, error) {
	if client.googleIdentity != nil {
		return client.googleCustomRole(ctx, common, roleID)
	}
	return client.run(ctx, "EscrowWriterRole", globalArguments(common, "iam", "roles", "describe", roleID, "--format=json"))
}

func parseEscrowRole(raw []byte, project string, definition IAMRoleDefinition) (string, error) {
	if !backupAuditExactJSON(raw, "name title description includedPermissions stage etag deleted") {
		return "", errEscrowIAM
	}
	role, err := iamParseRole(raw, project, definition.ID)
	if err != nil || !iamRoleMatches(role, definition) {
		return "", errEscrowIAM
	}
	canonical, err := json.Marshal(role)
	if err != nil {
		return "", errEscrowIAM
	}
	return backupHash(canonical), nil
}
func parseEscrowPolicy(raw []byte, role, writer string) (string, error) {
	if !backupAuditExactJSON(raw, "bindings role members etag version") {
		return "", errEscrowIAM
	}
	policy, err := iamParsePolicy(raw)
	if err != nil || len(policy.Bindings) != 1 {
		return "", errEscrowIAM
	}
	binding := policy.Bindings[0]
	if binding.Role != role || binding.Condition != nil || len(binding.Members) != 1 || binding.Members[0] != "serviceAccount:"+writer {
		return "", errEscrowIAM
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		return "", errEscrowIAM
	}
	return backupHash(canonical), nil
}
