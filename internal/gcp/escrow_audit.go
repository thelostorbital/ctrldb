// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

var errEscrowAudit = errors.New("escrow audit coverage unavailable, changed or incomplete")

// EscrowAuditObservation proves matching audit configuration at observation
// time, not delivery, retention, reader exclusion or permission to write values.
type EscrowAuditObservation struct {
	data                                 []byte
	digest, account, configurationSHA256 string
	observedAt, validUntil               time.Time
}

func (o EscrowAuditObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o EscrowAuditObservation) SHA256() string { return o.digest }
func (o EscrowAuditObservation) Matches(account string, desired host.EscrowConfiguration, now time.Time) bool {
	return len(o.data) > 0 && backupHash(o.data) == o.digest && account == o.account && desired.SHA256() != "" && desired.SHA256() == o.configurationSHA256 && !now.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

func escrowAuditCoverage(policies []backupAuditPolicy) bool {
	return auditCoverage(policies, map[string][]string{"secretmanager.googleapis.com": {"DATA_READ", "DATA_WRITE"}})
}

// ObserveEscrowAudit reads both complete ancestry snapshots. A denied parent
// read, inherited exemption, policy drift or expired observation yields no
// evidence. It never changes auditConfigs on the existing project or ancestors.
func (client *ReadClient) ObserveEscrowAudit(ctx context.Context, account string, c config.ProvisioningConfiguration) (EscrowAuditObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return EscrowAuditObservation{}, errEscrowAudit
	}
	desired, err := host.RenderProvisionedEscrow(c)
	if err != nil {
		return EscrowAuditObservation{}, errEscrowAudit
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return EscrowAuditObservation{}, errEscrowAudit
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	common, _, err := client.readIdentity(ctx, commandContext{account: account, project: c.Project()})
	if err != nil {
		return EscrowAuditObservation{}, err
	}
	before, err := client.readAuditSnapshot(ctx, common, escrowAuditCoverage)
	if err != nil {
		return EscrowAuditObservation{}, errEscrowAudit
	}
	after, err := client.readAuditSnapshot(ctx, common, escrowAuditCoverage)
	until, finished := started.Add(client.evidenceTTL), client.clock().UTC()
	if err != nil || before != after || ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return EscrowAuditObservation{}, errEscrowAudit
	}
	data, err := json.Marshal(struct {
		Schema, Account, ConfigurationSHA256, ProjectNumber, AuditSHA256 string
		ObservedAt, ValidUntil                                           time.Time
		DeliveryVerified, RetentionVerified, MutationAuthorized          bool
	}{"EscrowAuditConfigurationV1", account, desired.SHA256(), common.projectNumber, before, started, until, false, false, false})
	if err != nil {
		return EscrowAuditObservation{}, errEscrowAudit
	}
	return EscrowAuditObservation{data, backupHash(data), account, desired.SHA256(), started, until}, nil
}
