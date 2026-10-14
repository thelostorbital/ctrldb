// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

type diskGrowthNAT struct {
	sourceSHA              string
	externalIPs            int64
	observedAt, validUntil time.Time
	document               []byte
}

func (v diskGrowthNAT) JSON() []byte { return bytes.Clone(v.document) }

type growthNATReads struct {
	identity  func(context.Context) (string, error)
	router    func(context.Context, growthRouterTarget) ([]byte, error)
	addresses func(context.Context, growthRouterTarget) ([]byte, error)
}

// Count every address allocated to the original AUTO_ONLY gateway, including
// UNUSED mappings; forecast no release credit. Reads convey no mutation rights.
func observeGrowthNAT(ctx context.Context, source *diskGrowthSource, clock func() time.Time, ttl time.Duration, read growthNATReads) (diskGrowthNAT, error) {
	fail := func() (diskGrowthNAT, error) { return diskGrowthNAT{}, errRouterInsert }
	if ctx == nil || ctx.Err() != nil || source == nil || clock == nil || ttl <= 0 || read.identity == nil || read.router == nil || read.addresses == nil {
		return fail()
	}
	target, err := source.originalRouter()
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
	var addresses []byte
	for round := 0; round < 2; round++ {
		router, err := read.router(ctx, target)
		if err != nil || !current() {
			return fail()
		}
		canonical, err := matchProvisionedRouter(router, target.submission, target.operation)
		if err != nil || !bytes.Equal(canonical, target.router) {
			return fail()
		}
		ips, err := read.addresses(ctx, target)
		if err != nil || !current() {
			return fail()
		}
		parsed, err := parseRouterNATIPs(ips, target.natName)
		if err != nil || (round > 0 && !bytes.Equal(parsed, addresses)) {
			return fail()
		}
		addresses = parsed
	}
	number, err = read.identity(ctx)
	if err != nil || number != source.number || !current() {
		return fail()
	}
	var info routerNATIPInfo
	if json.Unmarshal(addresses, &info) != nil || len(info.Result) != 1 {
		return fail()
	}
	count := int64(len(info.Result[0].Mappings))
	document, err := json.Marshal(struct {
		Schema, SourceSHA256, ApplyOperationID, ProjectNumber, RouterID, NATName string
		Router, NATIPs                                                           json.RawMessage
		AllocatedExternalIPs                                                     int64
		ObservedAt, ValidUntil                                                   time.Time
	}{"DiskGrowthNATInventoryV1", digest, source.approval.Scope().OperationID, source.number, target.submission.routerID, target.natName, target.router, addresses, count, started, until})
	if err != nil || !current() {
		return fail()
	}
	return diskGrowthNAT{digest, count, started, until, document}, nil
}

func (c *ReadClient) readDiskGrowthNAT(ctx context.Context, runtime sdkRuntime, source *diskGrowthSource) (diskGrowthNAT, error) {
	if c == nil || c.boundary == nil || c.clock == nil || source == nil {
		return diskGrowthNAT{}, errRouterInsert
	}
	common := commandContext{account: source.inputs.Account, project: source.inputs.Project, region: source.inputs.Region}
	return observeGrowthNAT(ctx, source, c.clock, c.evidenceTTL, growthNATReads{
		identity: func(ctx context.Context) (string, error) {
			identity, _, err := c.readSDKIdentity(ctx, runtime, common)
			return identity.projectNumber, err
		},
		router: func(ctx context.Context, t growthRouterTarget) ([]byte, error) {
			return c.run(ctx, "growth original router", globalArguments(common, "compute", "routers", "describe", t.submission.routerID, "--region="+t.submission.target.Region, "--format=json("+provisionedRouterFields+")"))
		},
		addresses: func(ctx context.Context, t growthRouterTarget) ([]byte, error) {
			return c.run(ctx, "growth NAT allocation inventory", globalArguments(common, "compute", "routers", "get-nat-ip-info", t.submission.routerID, "--region="+t.submission.target.Region, "--format=json(result.natName,result.natIpInfoMappings)"))
		},
	})
}
func (v diskGrowthNAT) coveredBy(source *diskGrowthSource, externalIPs int64, now time.Time) bool {
	if source == nil || !source.unchanged() || !iamValidUTC(now) || now.Before(v.observedAt) || !now.Before(v.validUntil) || len(v.document) == 0 || externalIPs < 1 || externalIPs < v.externalIPs {
		return false
	}
	raw, err := json.Marshal(source.files)
	return err == nil && backupHash(raw) == v.sourceSHA
}
