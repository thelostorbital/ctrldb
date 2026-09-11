// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

const isolationT8StateSchemaV1 = "ctrldb.ctrlboard.dev/t8-global-isolation/v1"

type isolationT8Evidence struct {
	stateRevision string
	observedAt    time.Time
	validUntil    time.Time
	inventory     cleanup.Inventory
}

type isolationT8StatePayload struct {
	Schema            string            `json:"schema"`
	PreflightRevision string            `json:"preflightRevision"`
	Inventory         cleanup.Inventory `json:"inventory"`
}

// verifyGlobalIsolationForT8 proves provider-wide predicates which cannot be
// established by exact-name resource describes: API availability, CIDR
// uniqueness, absence of public MongoDB ingress, and a closed wipe inventory.
func (client *RunClient) verifyGlobalIsolationForT8(
	ctx context.Context,
	claim control.VerifiedPhaseClaim,
	envelope control.BootstrapEnvelopeV2,
	configuration config.HarnessConfiguration,
	preflight observation.HarnessPreflight,
) (isolationT8Evidence, error) {
	if client == nil || client.boundary == nil || ctx == nil {
		return isolationT8Evidence{}, runError(RunFailureInvalid, "T8 isolation client")
	}
	execution, err := bindVerifiedClaim(claim, envelope, client.account)
	if err != nil || execution.intent.Kind != bootstrap.IntentIsolationGate || execution.intent.StepID != "t8-isolation-gate" {
		return isolationT8Evidence{}, runError(RunFailureUnauthorized, "T8 isolation claim")
	}
	if client.project != configuration.Project() || !bootstrap.HarnessDesiredStateMatches(execution.desired, configuration, client.account) {
		return isolationT8Evidence{}, runError(RunFailureCrossProject, "T8 isolation target")
	}
	now := client.clock().UTC()
	if !preflight.Exhaustive() || preflight.GcloudVersion() != observation.SupportedGcloudVersion ||
		preflight.Account() != client.account || preflight.Project() != client.project ||
		preflight.Region() != configuration.Region() || preflight.Zone() != configuration.Zone() ||
		preflight.Revision() != claim.Record.ObservationRevision ||
		!preflight.ObservedAt().Equal(claim.Record.ObservedAt) || !preflight.ValidUntil().Equal(claim.Record.ObservationValidUntil) ||
		!utcInstant(now) || now.Before(claim.Record.ObservedAt) || !now.Before(execution.validUntil) || !preflight.FreshAt(now) {
		return isolationT8Evidence{}, runError(RunFailureUnauthorized, "T8 isolation preflight")
	}
	for _, service := range bootstrap.RequiredAPIs() {
		if preflight.APIState(service) != observation.APIEnabled {
			return isolationT8Evidence{}, runError(RunFailureVerification, "T8 required API")
		}
	}
	if err := verifyT8SubnetIsolation(preflight, configuration); err != nil {
		return isolationT8Evidence{}, err
	}
	public, err := preflight.PublicMongoDBIngressAt(now)
	if err != nil || len(public) != 0 {
		return isolationT8Evidence{}, runError(RunFailureVerification, "T8 public MongoDB ingress")
	}
	stepContext, cancel := context.WithTimeout(ctx, time.Duration(execution.intent.TimeoutSeconds)*time.Second)
	defer cancel()
	inventory, err := client.ObserveWipeInventory(stepContext)
	if err != nil {
		return isolationT8Evidence{}, err
	}
	if !inventory.Exhaustive || inventory.ProjectID != client.project || len(inventory.Unsupported) != 0 ||
		!inventory.ObservedAt.Before(inventory.ValidUntil) || !inventory.ObservedAt.Equal(now) {
		return isolationT8Evidence{}, runError(RunFailureVerification, "T8 wipe inventory")
	}
	if err := verifyT8CleanNamespace(inventory); err != nil {
		return isolationT8Evidence{}, err
	}
	verifiedAt := client.clock().UTC()
	validUntil := earliestVerifiedClaimDeadline(preflight.ValidUntil(), execution.validUntil, inventory.ValidUntil)
	if !utcInstant(verifiedAt) || verifiedAt.Before(now) || !verifiedAt.Before(validUntil) || !preflight.FreshAt(verifiedAt) {
		return isolationT8Evidence{}, runError(RunFailureUnauthorized, "T8 isolation completion freshness")
	}
	state := isolationT8StatePayload{Schema: isolationT8StateSchemaV1, PreflightRevision: preflight.Revision(), Inventory: inventory}
	revision, err := iamHashCanonical(state)
	if err != nil {
		return isolationT8Evidence{}, runError(RunFailureVerification, "T8 isolation revision")
	}
	return isolationT8Evidence{
		stateRevision: revision, observedAt: now, validUntil: validUntil, inventory: inventory,
	}, nil
}

func verifyT8SubnetIsolation(preflight observation.HarnessPreflight, configuration config.HarnessConfiguration) error {
	wanted, err := netip.ParsePrefix(configuration.CIDR())
	if err != nil || !wanted.Addr().Is4() || !wanted.Addr().IsPrivate() || wanted != wanted.Masked() {
		return runError(RunFailureVerification, "T8 subnet CIDR")
	}
	wantedProvider := "projects/" + configuration.Project() + "/regions/" + configuration.Region() + "/subnetworks/" + configuration.Subnet()
	matches := 0
	for _, subnet := range preflight.SubnetRanges() {
		candidate, err := netip.ParsePrefix(subnet.CIDR)
		if err != nil {
			return runError(RunFailureVerification, "T8 observed subnet CIDR")
		}
		if subnet.ProviderID == wantedProvider {
			if subnet.Name != configuration.Subnet() || subnet.Project != configuration.Project() ||
				subnet.Region != configuration.Region() || subnet.Secondary || candidate != wanted {
				return runError(RunFailureDrift, "T8 harness subnet")
			}
			matches++
			continue
		}
		if wanted.Overlaps(candidate) {
			return runError(RunFailureDrift, "T8 overlapping subnet")
		}
	}
	if matches != 1 {
		return runError(RunFailureDrift, "T8 harness subnet absence")
	}
	return nil
}

func verifyT8CleanNamespace(inventory cleanup.Inventory) error {
	for _, instance := range inventory.Instances {
		if strings.HasPrefix(instance.Identity.Name, config.TestResourcePrefix) {
			return runError(RunFailureVerification, "T8 residual test instance")
		}
	}
	for _, disk := range inventory.Disks {
		if strings.HasPrefix(disk.Identity.Name, config.TestResourcePrefix) {
			return runError(RunFailureVerification, "T8 residual test disk")
		}
	}
	for _, firewall := range inventory.Firewalls {
		if strings.HasPrefix(firewall.Identity.Name, config.TestResourcePrefix) &&
			firewall.Identity.Name != isolation.TestIAPSSHFirewallName && firewall.Identity.Name != isolation.TestInternalFirewallName {
			return runError(RunFailureVerification, "T8 residual test firewall")
		}
	}
	return nil
}
