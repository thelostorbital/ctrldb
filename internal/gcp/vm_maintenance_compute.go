// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

var errVMMaintenanceCompute = errors.New("VM maintenance requires the original protected running instance and both original attached disks")

// This is a read-only provider observation. A service signal or provider stop
// additionally needs guest inspection, protected current backup evidence,
// approved cost and recovery, and continuous ownership at the effect boundary.
type originalVMMaintenanceCompute struct {
	historyDigest, instanceSHA string
	capacity                   HostDiskCapacityBinding
	observedAt, validUntil     time.Time
}

func (v originalVMMaintenanceCompute) current(h *originalVMMaintenanceHistory, now time.Time) bool {
	return h != nil && h.current(now) && v.historyDigest == h.digest && storageSHA256Pattern.MatchString(v.instanceSHA) &&
		!now.Before(v.observedAt) && now.Before(v.validUntil) && !v.validUntil.After(h.review.ValidUntil) &&
		v.capacity.Matches(h.basis.source.host, h.basis.source.boot, h.basis.source.data, now)
}

type vmMaintenanceComputeReads struct {
	instance func(context.Context, teardownTarget) (teardownObservation, error)
	capacity func(context.Context, HostDiskTarget) (HostDiskCapacityBinding, error)
}

func originalMaintenanceInstance(raw teardownObservation, h *originalVMMaintenanceHistory) (string, error) {
	return originalMaintenanceInstanceIn(raw, h, "RUNNING")
}

// originalMaintenanceInstanceIn checks the original protected instance in the
// given power state ("RUNNING", or "TERMINATED" between a restart's stop and
// start) and returns the digest of its canonical fields.
func originalMaintenanceInstanceIn(raw teardownObservation, h *originalVMMaintenanceHistory, status string) (string, error) {
	fail := func() (string, error) { return "", errVMMaintenanceCompute }
	if !raw.Exists || h == nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw.Resource, &fields) != nil {
		return fail()
	}
	for _, field := range []string{"id", "name", "selfLink", "zone", "creationTimestamp", "status", "machineType", "deletionProtection", "disks"} {
		if _, ok := fields[field]; !ok {
			return fail()
		}
	}
	var vm struct {
		ID, Name, SelfLink, Zone, Created, Status, MachineType string
		DeletionProtection                                     *bool
	}
	if json.Unmarshal(fields["id"], &vm.ID) != nil || json.Unmarshal(fields["name"], &vm.Name) != nil ||
		json.Unmarshal(fields["selfLink"], &vm.SelfLink) != nil || json.Unmarshal(fields["zone"], &vm.Zone) != nil ||
		json.Unmarshal(fields["creationTimestamp"], &vm.Created) != nil || json.Unmarshal(fields["status"], &vm.Status) != nil ||
		json.Unmarshal(fields["machineType"], &vm.MachineType) != nil || json.Unmarshal(fields["deletionProtection"], &vm.DeletionProtection) != nil ||
		vm.DeletionProtection == nil || !*vm.DeletionProtection || vm.Status != status {
		return fail()
	}
	r := h.review
	created := r.Instance.CreatedAt.Format(time.RFC3339Nano)
	resource := provision.TeardownResource{Kind: "compute-instance", Name: r.Instance.Name, ID: r.Instance.ID, Location: r.Zone, Created: created}
	matched, err := teardownIdentify(resource, raw)
	if err != nil || !matched.present || !matched.protected || !computeSelfLinkMatches(vm.SelfLink, hostComputePath(h.basis.source.host, "instances", r.Instance.Name)) ||
		!computeSelfLinkMatches(vm.Zone, "projects/"+r.Project+"/zones/"+r.Zone) ||
		!computeSelfLinkMatches(vm.MachineType, "projects/"+r.Project+"/zones/"+r.Zone+"/machineTypes/"+r.MachineType) ||
		vm.ID != r.Instance.ID || vm.Name != r.Instance.Name || !teardownSameTime(vm.Created, created) {
		return fail()
	}
	canonical, err := json.Marshal(fields)
	if err != nil {
		return fail()
	}
	return backupHash(canonical), nil
}

func observeOriginalVMMaintenanceCompute(ctx context.Context, h *originalVMMaintenanceHistory, clock func() time.Time, ttl time.Duration, read vmMaintenanceComputeReads) (originalVMMaintenanceCompute, error) {
	fail := func() (originalVMMaintenanceCompute, error) {
		return originalVMMaintenanceCompute{}, errVMMaintenanceCompute
	}
	if ctx == nil || ctx.Err() != nil || h == nil || clock == nil || ttl <= 0 || ttl > time.Minute || read.instance == nil || read.capacity == nil {
		return fail()
	}
	started := clock().UTC()
	if !h.current(started) || h.review.InstanceStatus != "RUNNING" || h.review.Action == "start" {
		return fail()
	}
	until := started.Add(ttl)
	if h.review.ValidUntil.Before(until) {
		until = h.review.ValidUntil
	}
	if !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	current := func() bool {
		now := clock().UTC()
		valid := ctx.Err() == nil && !now.Before(previous) && now.Before(until) && h.current(now)
		previous = now
		return valid
	}
	target := teardownTarget{Account: h.review.Account, Project: h.review.Project, Kind: "compute-instance", Name: h.review.Instance.ID, Scope: h.review.Zone}
	if !target.validRead() {
		return fail()
	}
	first, err := read.instance(ctx, target)
	if err != nil || !current() {
		return fail()
	}
	digest, err := originalMaintenanceInstance(first, h)
	if err != nil || !current() {
		return fail()
	}
	capacity, err := read.capacity(ctx, h.basis.source.host)
	if err != nil || !current() || capacity.Attachment().ObservedAt().Before(started) ||
		capacity.Attachment().ObservedAt().After(clock().UTC()) ||
		!capacity.Matches(h.basis.source.host, h.basis.source.boot, h.basis.source.data, clock().UTC()) {
		return fail()
	}
	if capacity.Attachment().ValidUntil().Before(until) {
		until = capacity.Attachment().ValidUntil()
	}
	second, err := read.instance(ctx, target)
	if err != nil || !current() {
		return fail()
	}
	secondDigest, err := originalMaintenanceInstance(second, h)
	if err != nil || secondDigest != digest || !current() {
		return fail()
	}
	result := originalVMMaintenanceCompute{h.digest, digest, capacity, started, until}
	if !result.current(h, clock().UTC()) || ctx.Err() != nil {
		return fail()
	}
	return result, nil
}

func (c *ReadClient) readOriginalVMMaintenanceCompute(ctx context.Context, h *originalVMMaintenanceHistory) (originalVMMaintenanceCompute, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || h == nil || !h.current(c.clock().UTC()) {
		return originalVMMaintenanceCompute{}, errVMMaintenanceCompute
	}
	ttl := c.evidenceTTL
	if ttl > time.Minute {
		ttl = time.Minute
	}
	return observeOriginalVMMaintenanceCompute(ctx, h, c.clock, ttl, vmMaintenanceComputeReads{
		instance: func(readCtx context.Context, target teardownTarget) (teardownObservation, error) {
			return c.teardownReader(readCtx)(target)
		},
		capacity: c.ObserveHostDiskCapacity,
	})
}

// readOriginalVMMaintenanceStoppedInstance reads the original instance twice
// in the stopped state a restart leaves it in before its start, and returns
// the digest of the matching observations. It mints no disk binding (that
// requires a running guest); the start's power precondition separately
// checks the exact stopped instance and both disks.
func (c *ReadClient) readOriginalVMMaintenanceStoppedInstance(ctx context.Context, h *originalVMMaintenanceHistory) (string, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || h == nil || !h.current(c.clock().UTC()) || h.review.Action != "restart" {
		return "", errVMMaintenanceCompute
	}
	target := teardownTarget{Account: h.review.Account, Project: h.review.Project, Kind: "compute-instance", Name: h.review.Instance.ID, Scope: h.review.Zone}
	if !target.validRead() {
		return "", errVMMaintenanceCompute
	}
	read := c.teardownReader(ctx)
	digest := ""
	for pass := 0; pass < 2; pass++ {
		raw, err := read(target)
		if err != nil || ctx.Err() != nil {
			return "", errVMMaintenanceCompute
		}
		got, err := originalMaintenanceInstanceIn(raw, h, "TERMINATED")
		if err != nil || pass == 1 && got != digest {
			return "", errVMMaintenanceCompute
		}
		digest = got
	}
	return digest, nil
}
