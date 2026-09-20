// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// permissionProofContext proves identity and the permission API only. It is
// deliberately private and cannot be converted into exhaustive inventory.
// State discovery remains the responsibility of the lifecycle observation.
type permissionProofContext struct {
	account, project, region, zone, version string
	observedAt, validUntil                  time.Time
	troubleshooterEnabled                   bool
}

func (proof permissionProofContext) validFor(account string, configuration config.HarnessConfiguration, now time.Time) bool {
	return iamHumanAccountPattern.MatchString(account) && iamProjectIDPattern.MatchString(configuration.Project()) &&
		proof.account == account && proof.project == configuration.Project() &&
		proof.region == configuration.Region() && proof.zone == configuration.Zone() &&
		proof.region != "" && proof.zone != "" && proof.version == observation.SupportedGcloudVersion &&
		iamValidUTC(now) && iamValidUTC(proof.observedAt) && iamValidUTC(proof.validUntil) &&
		!now.Before(proof.observedAt) && now.Before(proof.validUntil) &&
		proof.validUntil.Sub(proof.observedAt) <= observation.MaxEvidenceLifetime && proof.troubleshooterEnabled
}

func (client *ReadClient) observePermissionContext(ctx context.Context, account string, configuration config.HarnessConfiguration) (permissionProofContext, error) {
	if client == nil || client.boundary == nil || client.clock == nil || ctx == nil || !accountPattern.MatchString(account) ||
		configuration.Project() == "" || configuration.Region() == "" || configuration.Zone() == "" {
		return permissionProofContext{}, &ReadError{kind: ReadFailureInvalid, source: "permission context"}
	}
	observedAt := client.clock().UTC()
	if observedAt.IsZero() {
		return permissionProofContext{}, &ReadError{kind: ReadFailureInvalid, source: "permission clock"}
	}
	common := commandContext{account: account, project: configuration.Project(), region: configuration.Region(), zone: configuration.Zone()}
	common, version, err := client.readIdentity(ctx, common)
	if err != nil {
		return permissionProofContext{}, err
	}
	apis, err := client.readAPIs(ctx, common, []string{IAMTroubleshooterAPI})
	if err != nil {
		return permissionProofContext{}, err
	}
	proof := permissionProofContext{account: account, project: common.project, region: common.region, zone: common.zone, version: version,
		observedAt: observedAt, validUntil: observedAt.Add(client.evidenceTTL)}
	for _, api := range apis {
		if api.Name == IAMTroubleshooterAPI && api.State == observation.APIEnabled {
			proof.troubleshooterEnabled = true
		}
	}
	if !proof.validFor(account, configuration, client.clock().UTC()) {
		return permissionProofContext{}, &ReadError{kind: ReadFailureIdentity, source: "permission context expired or unavailable"}
	}
	return proof, nil
}
