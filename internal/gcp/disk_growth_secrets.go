// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strings"
	"time"
)

type diskGrowthSecrets struct {
	sourceSHA              string
	inventories            []growthSecretInventory
	billableReplicas       int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthSecrets) JSON() []byte { return bytes.Clone(v.document) }

type growthSecretReads struct {
	identity func(context.Context) (string, error)
	metadata func(context.Context, growthSecretTarget) ([]byte, error)
	versions func(context.Context, growthSecretTarget) ([]byte, error)
}

// Load original custody before the digest, then bracket two complete metadata
// inventories with authenticated project reads. Version payloads are never read.
func observeGrowthSecrets(ctx context.Context, source *diskGrowthSource, clock func() time.Time, ttl time.Duration, read growthSecretReads) (diskGrowthSecrets, error) {
	fail := func() (diskGrowthSecrets, error) { return diskGrowthSecrets{}, errEscrowVersions }
	if ctx == nil || ctx.Err() != nil || source == nil || clock == nil || ttl <= 0 || read.identity == nil || read.metadata == nil || read.versions == nil {
		return fail()
	}
	targets, err := source.originalSecrets()
	if err != nil {
		return fail()
	}
	started := clock().UTC()
	if !iamValidUTC(started) || started.Before(source.completion.CompletedAt) {
		return fail()
	}
	until, last := started.Add(ttl), started
	raw, err := json.Marshal(source.files)
	if err != nil {
		return fail()
	}
	digest := backupHash(raw)
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	current := func() bool {
		now := clock().UTC()
		raw, err := json.Marshal(source.files)
		ok := err == nil && ctx.Err() == nil && !now.Before(last) && now.Before(until) && source.unchanged() && backupHash(raw) == digest
		last = now
		return ok
	}
	number, err := read.identity(ctx)
	if err != nil || number != source.number || !current() {
		return fail()
	}
	v := diskGrowthSecrets{sourceSHA: digest, observedAt: started, validUntil: until}
	for round := 0; round < 2; round++ {
		for i, target := range targets {
			metadata, err := read.metadata(ctx, target)
			if err != nil || !current() {
				return fail()
			}
			versions, err := read.versions(ctx, target)
			if err != nil || !current() {
				return fail()
			}
			inventory, err := parseGrowthSecretInventory(metadata, versions, target.Identity, source.number, target.Environment, target.Purpose, target.Regions, last)
			if err != nil {
				return fail()
			}
			if round == 0 {
				if v.billableReplicas > math.MaxInt64-inventory.BillableReplicas {
					return fail()
				}
				v.billableReplicas += inventory.BillableReplicas
				v.inventories = append(v.inventories, inventory)
			} else if !sameGrowthRecord(inventory, v.inventories[i]) {
				return fail()
			}
		}
	}
	number, err = read.identity(ctx)
	if err != nil || number != source.number || !current() {
		return fail()
	}
	v.document, err = json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ProjectNumber string
		Inventories                                           []growthSecretInventory
		BillableVersionReplicas                               int64
		ObservedAt, ValidUntil                                time.Time
	}{"DiskGrowthSecretInventoryV1", digest, source.approval.Scope().OperationID, source.number, v.inventories, v.billableReplicas, started, until})
	if err != nil || !current() {
		return fail()
	}
	return v, nil
}

func (c *ReadClient) readDiskGrowthSecrets(ctx context.Context, runtime sdkRuntime, source *diskGrowthSource) (diskGrowthSecrets, error) {
	if c == nil || c.boundary == nil || c.clock == nil || source == nil {
		return diskGrowthSecrets{}, errEscrowVersions
	}
	common := commandContext{account: source.inputs.Account, project: source.inputs.Project}
	return observeGrowthSecrets(ctx, source, c.clock, c.evidenceTTL, growthSecretReads{
		identity: func(ctx context.Context) (string, error) {
			identity, _, err := c.readSDKIdentity(ctx, runtime, common)
			return identity.projectNumber, err
		},
		metadata: func(ctx context.Context, target growthSecretTarget) ([]byte, error) {
			id := strings.TrimPrefix(target.Identity.Name, "projects/"+common.project+"/secrets/")
			return c.run(ctx, "growth secret metadata", globalArguments(common, "secrets", "describe", id, "--format=json"))
		},
		versions: func(ctx context.Context, target growthSecretTarget) ([]byte, error) {
			id := strings.TrimPrefix(target.Identity.Name, "projects/"+common.project+"/secrets/")
			// The SDK exhausts pagination. No filter or limit may hide billed versions.
			return c.run(ctx, "growth secret versions", globalArguments(common, "secrets", "versions", "list", id, "--format="+escrowVersionsProjection))
		},
	})
}

func (v diskGrowthSecrets) coveredBy(source *diskGrowthSource, replicas int64, now time.Time) bool {
	if source == nil || !source.unchanged() || !iamValidUTC(now) || now.Before(v.observedAt) || !now.Before(v.validUntil) || len(v.document) == 0 || len(v.inventories) < 6 || replicas < v.billableReplicas {
		return false
	}
	raw, err := json.Marshal(source.files)
	if err != nil || backupHash(raw) != v.sourceSHA {
		return false
	}
	minimum, err := source.plan.InitialDeploymentVersionReplicas(approvedAt(source.approval))
	return err == nil && replicas >= minimum
}
