// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/cleanup"
)

const (
	schemaWipeInstances       = "gcloud-560/wipe-compute-instances-v1"
	schemaWipeDisks           = "gcloud-560/wipe-compute-disks-v1"
	schemaWipeFirewalls       = "gcloud-560/wipe-compute-firewalls-v1"
	schemaWipeSnapshots       = "gcloud-560/wipe-compute-snapshots-v1"
	schemaWipeAddresses       = "gcloud-560/wipe-compute-addresses-v1"
	schemaWipeResourcePolicy  = "gcloud-560/wipe-compute-resource-policies-v1"
	wipeInstancesFormat       = "json(name,zone,creationTimestamp,labels,disks.source)"
	wipeDisksFormat           = "json(name,zone,region,creationTimestamp,labels,users)"
	wipeFirewallsFormat       = "json(name,creationTimestamp,description)"
	wipeGlobalNameFormat      = "json(name)"
	wipeRegionalNameFormat    = "json(name,region)"
	computeSnapshotKind       = isolation.ResourceKind("snapshots")
	computeAddressKind        = isolation.ResourceKind("addresses")
	computeResourcePolicyKind = isolation.ResourceKind("resourcePolicies")
)

type wipeInstanceWire struct {
	Name              string            `json:"name"`
	Zone              string            `json:"zone"`
	CreationTimestamp string            `json:"creationTimestamp"`
	Labels            map[string]string `json:"labels"`
	Disks             []struct {
		Source string `json:"source"`
	} `json:"disks"`
}

type wipeDiskWire struct {
	Name              string            `json:"name"`
	Zone              string            `json:"zone"`
	Region            string            `json:"region"`
	CreationTimestamp string            `json:"creationTimestamp"`
	Labels            map[string]string `json:"labels"`
	Users             []string          `json:"users"`
}

type wipeFirewallWire struct {
	Name              string `json:"name"`
	CreationTimestamp string `json:"creationTimestamp"`
	Description       string `json:"description"`
}

type wipeInventoryPayload struct {
	Project          string              `json:"project"`
	Instances        []wipeInstanceWire  `json:"instances"`
	Disks            []wipeDiskWire      `json:"disks"`
	Firewalls        []wipeFirewallWire  `json:"firewalls"`
	Snapshots        []namedGlobalWire   `json:"snapshots"`
	Addresses        []namedRegionalWire `json:"addresses"`
	ResourcePolicies []namedRegionalWire `json:"resourcePolicies"`
}

// ObserveWipeInventory lists every instance, disk, and classic firewall in the
// client's project together with the test-namespace members of the kinds the
// wipe must refuse. Any failed listing prevents an exhaustive inventory.
func (client *RunClient) ObserveWipeInventory(ctx context.Context) (cleanup.Inventory, error) {
	if client == nil || ctx == nil {
		return cleanup.Inventory{}, runError(RunFailureInvalid, "inventory context")
	}
	observedAt := client.clock().UTC()
	if observedAt.IsZero() {
		return cleanup.Inventory{}, runError(RunFailureInvalid, "inventory clock")
	}
	payload := wipeInventoryPayload{Project: client.project}
	if err := client.list(ctx, schemaWipeInstances, wipeInstancesFormat, []string{"compute", "instances", "list"}, &payload.Instances); err != nil {
		return cleanup.Inventory{}, err
	}
	if err := client.list(ctx, schemaWipeDisks, wipeDisksFormat, []string{"compute", "disks", "list"}, &payload.Disks); err != nil {
		return cleanup.Inventory{}, err
	}
	if err := client.list(ctx, schemaWipeFirewalls, wipeFirewallsFormat, []string{"compute", "firewall-rules", "list"}, &payload.Firewalls); err != nil {
		return cleanup.Inventory{}, err
	}
	if err := client.list(ctx, schemaWipeSnapshots, wipeGlobalNameFormat, []string{"compute", "snapshots", "list"}, &payload.Snapshots); err != nil {
		return cleanup.Inventory{}, err
	}
	if err := client.list(ctx, schemaWipeAddresses, wipeRegionalNameFormat, []string{"compute", "addresses", "list"}, &payload.Addresses); err != nil {
		return cleanup.Inventory{}, err
	}
	if err := client.list(ctx, schemaWipeResourcePolicy, wipeRegionalNameFormat, []string{"compute", "resource-policies", "list"}, &payload.ResourcePolicies); err != nil {
		return cleanup.Inventory{}, err
	}
	return client.buildInventory(payload, observedAt)
}

func (client *RunClient) list(ctx context.Context, source, format string, command []string, target any) error {
	data, err := client.run(ctx, source, client.arguments(format, command...))
	if err != nil {
		return runError(RunFailureInventoryRead, source)
	}
	if err := decodeProviderJSON(data, target, false); err != nil {
		return runError(RunFailureSchema, source)
	}
	return nil
}

func (client *RunClient) buildInventory(payload wipeInventoryPayload, observedAt time.Time) (cleanup.Inventory, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return cleanup.Inventory{}, runError(RunFailureSchema, "inventory revision")
	}
	digest := sha256.Sum256(encoded)
	inventory := cleanup.Inventory{
		ProjectID: client.project, Revision: hex.EncodeToString(digest[:]),
		ObservedAt: observedAt, ValidUntil: observedAt.Add(cleanup.MaxInventoryLifetime), Exhaustive: true,
	}
	for _, item := range payload.Instances {
		zone, ok := normalizeComputeLocation(item.Zone, client.project, "zones")
		if !ok {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeInstances)
		}
		identity, err := client.identity(isolation.ComputeInstanceKind, isolation.ResourceScopeZone, zone, item.Name)
		if err != nil {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeInstances)
		}
		createdAt, err := parseCreationTimestamp(item.CreationTimestamp)
		if err != nil {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeInstances)
		}
		disks := make([]string, 0, len(item.Disks))
		for _, disk := range item.Disks {
			disks = append(disks, lastPathSegment(disk.Source))
		}
		inventory.Instances = append(inventory.Instances, cleanup.InstanceObservation{Identity: identity, Labels: cloneStringMap(item.Labels), CreatedAt: createdAt, AttachedDisks: disks})
	}
	for _, item := range payload.Disks {
		if (item.Zone == "") == (item.Region == "") {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeDisks)
		}
		scope, location, ok := isolation.ResourceScopeZone, "", false
		if item.Zone != "" {
			location, ok = normalizeComputeLocation(item.Zone, client.project, "zones")
		} else {
			scope = isolation.ResourceScopeRegion
			location, ok = normalizeComputeLocation(item.Region, client.project, "regions")
		}
		if !ok {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeDisks)
		}
		identity, err := client.identity(isolation.ComputeDiskKind, scope, location, item.Name)
		if err != nil {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeDisks)
		}
		createdAt, err := parseCreationTimestamp(item.CreationTimestamp)
		if err != nil {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeDisks)
		}
		users := make([]string, 0, len(item.Users))
		for _, user := range item.Users {
			users = append(users, lastPathSegment(user))
		}
		inventory.Disks = append(inventory.Disks, cleanup.DiskObservation{Identity: identity, Labels: cloneStringMap(item.Labels), CreatedAt: createdAt, AttachedInstances: users})
	}
	for _, item := range payload.Firewalls {
		identity, err := client.identity(isolation.ComputeFirewallKind, isolation.ResourceScopeGlobal, "global", item.Name)
		if err != nil {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeFirewalls)
		}
		createdAt, err := parseCreationTimestamp(item.CreationTimestamp)
		if err != nil {
			return cleanup.Inventory{}, runError(RunFailureSchema, schemaWipeFirewalls)
		}
		inventory.Firewalls = append(inventory.Firewalls, cleanup.FirewallObservation{Identity: identity, Description: item.Description, CreatedAt: createdAt})
	}
	unsupported, err := client.unsupportedResources(payload)
	if err != nil {
		return cleanup.Inventory{}, err
	}
	inventory.Unsupported = unsupported
	return inventory, nil
}

// unsupportedResources keeps only test-namespace members of kinds outside the
// closed capability set so the selector refuses the inventory if any exists.
func (client *RunClient) unsupportedResources(payload wipeInventoryPayload) ([]cleanup.UnsupportedObservation, error) {
	var result []cleanup.UnsupportedObservation
	for _, item := range payload.Snapshots {
		if !strings.HasPrefix(item.Name, config.TestResourcePrefix) {
			continue
		}
		identity, err := client.identity(computeSnapshotKind, isolation.ResourceScopeGlobal, "global", item.Name)
		if err != nil {
			return nil, runError(RunFailureSchema, schemaWipeSnapshots)
		}
		result = append(result, cleanup.UnsupportedObservation{Identity: identity})
	}
	for _, group := range []struct {
		items  []namedRegionalWire
		kind   isolation.ResourceKind
		source string
	}{{payload.Addresses, computeAddressKind, schemaWipeAddresses}, {payload.ResourcePolicies, computeResourcePolicyKind, schemaWipeResourcePolicy}} {
		for _, item := range group.items {
			if !strings.HasPrefix(item.Name, config.TestResourcePrefix) {
				continue
			}
			region, ok := normalizeComputeLocation(item.Region, client.project, "regions")
			if !ok {
				return nil, runError(RunFailureSchema, group.source)
			}
			identity, err := client.identity(group.kind, isolation.ResourceScopeRegion, region, item.Name)
			if err != nil {
				return nil, runError(RunFailureSchema, group.source)
			}
			result = append(result, cleanup.UnsupportedObservation{Identity: identity})
		}
	}
	return result, nil
}

func (client *RunClient) identity(kind isolation.ResourceKind, scope isolation.ResourceScope, location, name string) (isolation.ResourceIdentity, error) {
	identity := isolation.ResourceIdentity{Project: client.project, Service: isolation.ComputeServiceName, Kind: kind, Scope: scope, Location: location, Name: name}
	key, err := isolation.CanonicalTargetKey(identity)
	if err != nil {
		return isolation.ResourceIdentity{}, err
	}
	identity.CanonicalKey = key
	return identity, nil
}

func parseCreationTimestamp(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func lastPathSegment(value string) string {
	trimmed := strings.TrimSuffix(value, "/")
	return trimmed[strings.LastIndex(trimmed, "/")+1:]
}

func cloneStringMap(values map[string]string) map[string]string {
	result := make(map[string]string, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}
