// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

const (
	schemaInstanceDelete   = "gcloud-560/compute-instances-delete-v1"
	schemaDiskDelete       = "gcloud-560/compute-disks-delete-v1"
	schemaFirewallDelete   = "gcloud-560/compute-firewall-rules-delete-v1"
	schemaInstanceObserve  = "gcloud-560/compute-instances-describe-v1"
	schemaDiskObserve      = "gcloud-560/compute-disks-describe-v1"
	schemaFirewallObserve  = "gcloud-560/compute-firewall-rules-describe-v1"
	schemaInstanceAbsent   = "gcloud-560/compute-instances-list-absence-v1"
	schemaDiskAbsent       = "gcloud-560/compute-disks-list-absence-v1"
	schemaFirewallAbsent   = "gcloud-560/compute-firewall-rules-list-absence-v1"
	deleteFormat           = "json(name)"
	deletionIdentityFormat = "json(name,id,zone,region)"
)

// WipeDeleter is the only delete surface in this package. It executes solely
// sealed cleanup deletions produced by the cleanup selector, pinned to the
// client's explicit project, and never accepts a plain resource name.
type WipeDeleter struct {
	client *RunClient
}

var _ cleanup.Deleter = (*WipeDeleter)(nil)

// WipeDeleter returns the delete adapter bound to this client's identity.
func (client *RunClient) WipeDeleter() *WipeDeleter {
	return &WipeDeleter{client: client}
}

// Delete issues exactly one foreground delete for one sealed deletion.
func (deleter *WipeDeleter) Delete(ctx context.Context, deletion cleanup.Deletion) error {
	if deleter == nil || deleter.client == nil {
		return runError(RunFailureInvalid, "delete adapter")
	}
	if !deletion.Sealed() {
		return runError(RunFailureUnsealed, "deletion")
	}
	identity := deletion.Identity
	if identity.Project != deleter.client.project {
		return runError(RunFailureCrossProject, "deletion")
	}
	if identity.Service != isolation.ComputeServiceName || !runJobNamePattern.MatchString(identity.Name) {
		return runError(RunFailureUnsupported, "deletion")
	}
	if err := deleter.fresh(deletion); err != nil {
		return err
	}
	fresh, err := deleter.observe(ctx, deletion)
	if err != nil {
		return err
	}
	if err := cleanup.VerifyFreshDeletion(deletion, fresh); err != nil {
		return runError(RunFailureDrift, "deletion observation")
	}
	if err := deleter.fresh(deletion); err != nil {
		return err
	}
	source, arguments, err := deleteArguments(deletion)
	if err != nil {
		return err
	}
	_, deleteErr := deleter.client.run(ctx, source, deleter.client.arguments(deleteFormat, arguments...))
	absenceErr := deleter.verifyAbsent(ctx, deletion)
	if absenceErr == nil {
		return nil
	}
	if deleteErr != nil {
		return runMutationError(deleteErr, RunFailureProcess, source, domain.MutationUnknown)
	}
	return absenceErr
}

func (deleter *WipeDeleter) fresh(deletion cleanup.Deletion) error {
	now := deleter.client.clock()
	if now.IsZero() {
		return runError(RunFailureUnauthorized, "deletion inventory window")
	}
	if _, offset := now.Zone(); offset != 0 || now.Before(deletion.SelectedAt) || !now.Before(deletion.ValidUntil) {
		return runError(RunFailureUnauthorized, "deletion inventory window")
	}
	return nil
}

func (deleter *WipeDeleter) observe(ctx context.Context, deletion cleanup.Deletion) (any, error) {
	source, arguments, err := deletionObservationArguments(deletion, false)
	if err != nil {
		return nil, err
	}
	data, err := deleter.client.run(ctx, source, deleter.client.arguments(observationFormat(deletion), arguments...))
	if err != nil {
		return nil, err
	}
	switch deletion.Capability {
	case isolation.CleanupComputeInstances:
		var wire wipeInstanceWire
		if decodeNetworkProviderJSON(data, &wire) != nil {
			return nil, runError(RunFailureSchema, source)
		}
		inventory, buildErr := deleter.client.buildInventory(wipeInventoryPayload{Project: deleter.client.project, Instances: []wipeInstanceWire{wire}}, deleter.client.clock().UTC())
		if buildErr != nil || len(inventory.Instances) != 1 {
			return nil, runError(RunFailureSchema, source)
		}
		return inventory.Instances[0], nil
	case isolation.CleanupComputeDisks:
		var wire wipeDiskWire
		if decodeNetworkProviderJSON(data, &wire) != nil {
			return nil, runError(RunFailureSchema, source)
		}
		inventory, buildErr := deleter.client.buildInventory(wipeInventoryPayload{Project: deleter.client.project, Disks: []wipeDiskWire{wire}}, deleter.client.clock().UTC())
		if buildErr != nil || len(inventory.Disks) != 1 {
			return nil, runError(RunFailureSchema, source)
		}
		return inventory.Disks[0], nil
	case isolation.CleanupComputeFirewalls:
		var wire wipeFirewallWire
		if decodeNetworkProviderJSON(data, &wire) != nil {
			return nil, runError(RunFailureSchema, source)
		}
		inventory, buildErr := deleter.client.buildInventory(wipeInventoryPayload{Project: deleter.client.project, Firewalls: []wipeFirewallWire{wire}}, deleter.client.clock().UTC())
		if buildErr != nil || len(inventory.Firewalls) != 1 {
			return nil, runError(RunFailureSchema, source)
		}
		return inventory.Firewalls[0], nil
	default:
		return nil, runError(RunFailureUnsupported, "deletion observation")
	}
}

func (deleter *WipeDeleter) verifyAbsent(ctx context.Context, deletion cleanup.Deletion) error {
	source, arguments, err := deletionObservationArguments(deletion, true)
	if err != nil {
		return err
	}
	data, err := deleter.client.run(ctx, source, deleter.client.arguments(deletionIdentityFormat, arguments...))
	if err != nil {
		return err
	}
	var wire []struct {
		Name   string `json:"name"`
		ID     string `json:"id"`
		Zone   string `json:"zone"`
		Region string `json:"region"`
	}
	if decodeNetworkProviderJSON(data, &wire) != nil {
		return runError(RunFailureSchema, source)
	}
	if len(wire) != 0 {
		return runError(RunFailureVerification, source)
	}
	return nil
}

func observationFormat(deletion cleanup.Deletion) string {
	switch deletion.Capability {
	case isolation.CleanupComputeInstances:
		return wipeInstancesFormat
	case isolation.CleanupComputeDisks:
		return wipeDisksFormat
	case isolation.CleanupComputeFirewalls:
		return wipeFirewallsFormat
	default:
		return deletionIdentityFormat
	}
}

func deletionObservationArguments(deletion cleanup.Deletion, list bool) (string, []string, error) {
	identity := deletion.Identity
	verb, suffix := "describe", []string{identity.Name}
	if list {
		verb, suffix = "list", []string{"--filter=name=" + identity.Name}
	}
	switch deletion.Capability {
	case isolation.CleanupComputeInstances:
		if identity.Kind != isolation.ComputeInstanceKind || identity.Scope != isolation.ResourceScopeZone {
			return "", nil, runError(RunFailureUnsupported, schemaInstanceObserve)
		}
		locationFlag := "--zone="
		if list {
			locationFlag = "--zones="
		}
		suffix = append(suffix, locationFlag+identity.Location)
		source := schemaInstanceObserve
		if list {
			source = schemaInstanceAbsent
		}
		return source, append([]string{"compute", "instances", verb}, suffix...), nil
	case isolation.CleanupComputeDisks:
		if identity.Kind != isolation.ComputeDiskKind {
			return "", nil, runError(RunFailureUnsupported, schemaDiskObserve)
		}
		locationFlag := "--zone="
		if identity.Scope == isolation.ResourceScopeRegion {
			locationFlag = "--region="
		} else if identity.Scope != isolation.ResourceScopeZone {
			return "", nil, runError(RunFailureUnsupported, schemaDiskObserve)
		}
		if list {
			if identity.Scope == isolation.ResourceScopeRegion {
				locationFlag = "--regions="
			} else {
				locationFlag = "--zones="
			}
		}
		suffix = append(suffix, locationFlag+identity.Location)
		source := schemaDiskObserve
		if list {
			source = schemaDiskAbsent
		}
		return source, append([]string{"compute", "disks", verb}, suffix...), nil
	case isolation.CleanupComputeFirewalls:
		if identity.Kind != isolation.ComputeFirewallKind || identity.Scope != isolation.ResourceScopeGlobal {
			return "", nil, runError(RunFailureUnsupported, schemaFirewallObserve)
		}
		source := schemaFirewallObserve
		if list {
			source = schemaFirewallAbsent
		}
		return source, append([]string{"compute", "firewall-rules", verb}, suffix...), nil
	default:
		return "", nil, runError(RunFailureUnsupported, "deletion observation")
	}
}

func deleteArguments(deletion cleanup.Deletion) (string, []string, error) {
	identity := deletion.Identity
	switch deletion.Capability {
	case isolation.CleanupComputeInstances:
		if identity.Kind != isolation.ComputeInstanceKind || identity.Scope != isolation.ResourceScopeZone || !runZonePattern.MatchString(identity.Location) || !deletion.KeepDisks {
			return "", nil, runError(RunFailureUnsupported, schemaInstanceDelete)
		}
		return schemaInstanceDelete, []string{"compute", "instances", "delete", identity.Name, "--zone=" + identity.Location, "--keep-disks=all"}, nil
	case isolation.CleanupComputeDisks:
		if identity.Kind != isolation.ComputeDiskKind || deletion.KeepDisks {
			return "", nil, runError(RunFailureUnsupported, schemaDiskDelete)
		}
		switch identity.Scope {
		case isolation.ResourceScopeZone:
			if !runZonePattern.MatchString(identity.Location) {
				return "", nil, runError(RunFailureUnsupported, schemaDiskDelete)
			}
			return schemaDiskDelete, []string{"compute", "disks", "delete", identity.Name, "--zone=" + identity.Location}, nil
		case isolation.ResourceScopeRegion:
			if !runRegionPattern.MatchString(identity.Location) {
				return "", nil, runError(RunFailureUnsupported, schemaDiskDelete)
			}
			return schemaDiskDelete, []string{"compute", "disks", "delete", identity.Name, "--region=" + identity.Location}, nil
		}
		return "", nil, runError(RunFailureUnsupported, schemaDiskDelete)
	case isolation.CleanupComputeFirewalls:
		if identity.Kind != isolation.ComputeFirewallKind || identity.Scope != isolation.ResourceScopeGlobal || identity.Location != "global" || deletion.KeepDisks {
			return "", nil, runError(RunFailureUnsupported, schemaFirewallDelete)
		}
		return schemaFirewallDelete, []string{"compute", "firewall-rules", "delete", identity.Name}, nil
	default:
		return "", nil, runError(RunFailureUnsupported, "deletion")
	}
}
