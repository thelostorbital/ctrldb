// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// An observation is not dispatch authority. The shared host/operator barrier
// must remain held while an automation consumes this current observation.
type automationLockObservation struct {
	target                 hostlock.Target
	generation, digest     string
	observedAt, validUntil time.Time
}

func (o automationLockObservation) fresh(target hostlock.Target, now time.Time) bool {
	return target.Valid() && o.target == target && validBootNumber(o.generation) && hashPattern.MatchString(o.digest) && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

type automationLockObject struct {
	Bucket         string      `json:"bucket"`
	Name           string      `json:"name"`
	Generation     json.Number `json:"generation"`
	Metageneration json.Number `json:"metageneration"`
	Size           json.Number `json:"size"`
	CRC32C         string      `json:"crc32c"`
	Created        time.Time   `json:"timeCreated"`
}

const automationBucketFields = "name,projectNumber,generation,timeCreated"
const automationLockFields = "bucket,name,generation,metageneration,size,crc32c,timeCreated"

// observeAutomationLock uses only the VM's attached scoped identity and fixed
// Google TLS endpoints. It neither creates nor renews a lock, caches a token,
// retries a read, adopts a name-only bucket, nor treats absence as released.
func observeAutomationLock(ctx context.Context, target hostlock.Target, resources BootResourceIdentity, metadata, api *http.Client) (automationLockObservation, error) {
	snapshot, err := readHostLockSnapshot(ctx, target, resources, metadata, api)
	if err != nil {
		return automationLockObservation{}, hostlock.ErrUnavailable
	}
	released, err := hostlock.ParseReleased(snapshot.raw, target.Project, target.Environment)
	if err != nil {
		return automationLockObservation{}, hostlock.ErrUnavailable
	}
	return automationLockObservation{target, snapshot.object.Generation.String(), released.SHA256(), snapshot.observedAt, snapshot.validUntil}, nil
}

type hostLockSnapshot struct {
	raw                    []byte
	object                 automationLockObject
	observedAt, validUntil time.Time
}

// errHostLockReplaced reports only that a new object generation replaced the
// lock between the reads of one snapshot. It proves nothing about the owner.
var errHostLockReplaced = fmt.Errorf("lock replaced during its read: %w", hostlock.ErrUnavailable)

// State classification occurs only after both original bucket identity and
// exact object generation/metadata have bracketed the integrity-checked bytes.
// This shared read cannot authorize either maintenance or ordinary automation.
func readHostLockSnapshot(ctx context.Context, target hostlock.Target, resources BootResourceIdentity, metadata, api *http.Client) (hostLockSnapshot, error) {
	fail := func() (hostLockSnapshot, error) { return hostLockSnapshot{}, hostlock.ErrUnavailable }
	if ctx == nil || ctx.Err() != nil || metadata == nil || api == nil || !target.Valid() || !resources.valid() || target.Project != resources.Project || target.ProjectNumber != resources.ProjectNumber {
		return fail()
	}
	started := walltime.Now()
	until := started.Add(30 * time.Second)
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if verifyHostIdentity(ctx, metadata, resources.request()) != nil {
		return fail()
	}
	token, err := readEscrowToken(ctx, metadata, resources.ServiceAccount, resources.ProjectNumber)
	if err != nil {
		return fail()
	}
	defer func() { token.value = "" }()
	bucketPath := "b/" + url.PathEscape(target.Bucket)
	objectPath := bucketPath + "/o/" + url.PathEscape(target.ObjectName())
	if readAutomationBucket(ctx, api, token, bucketPath, target) != nil {
		return fail()
	}
	before, err := readAutomationLockObject(ctx, api, token, objectPath, target)
	if err != nil {
		return fail()
	}
	replaced := func(now automationLockObject) bool { return now.Generation != before.Generation }
	raw, err := googleHostLockMedia(ctx, api, token, objectPath, target, before.Generation.String(), before.Metageneration.String())
	if err != nil {
		// The pinned generation is gone once a renewal replaces the object.
		if current, readErr := readAutomationLockObject(ctx, api, token, objectPath, target); readErr == nil && replaced(current) {
			return hostLockSnapshot{}, errHostLockReplaced
		}
		return fail()
	}
	if int64(len(raw)) != beforeSize(before) {
		return fail()
	}
	checksum, err := base64.StdEncoding.Strict().DecodeString(before.CRC32C)
	if err != nil || len(checksum) != 4 || base64.StdEncoding.EncodeToString(checksum) != before.CRC32C || binary.BigEndian.Uint32(checksum) != crc32.Checksum(raw, crc32.MakeTable(crc32.Castagnoli)) {
		return fail()
	}
	after, err := readAutomationLockObject(ctx, api, token, objectPath, target)
	if err == nil && replaced(after) {
		return hostLockSnapshot{}, errHostLockReplaced
	}
	if err != nil || before != after || readAutomationBucket(ctx, api, token, bucketPath, target) != nil || verifyHostIdentity(ctx, metadata, resources.request()) != nil {
		return fail()
	}
	now := walltime.Now()
	if ctx.Err() != nil || now.Before(started) || !now.Before(until) || !now.Before(token.expires) {
		return fail()
	}
	return hostLockSnapshot{raw, before, started, until}, nil
}

func beforeSize(o automationLockObject) int64 {
	n, err := strconv.ParseInt(o.Size.String(), 10, 64)
	if err != nil || n <= 0 || n > 64<<10 || strconv.FormatInt(n, 10) != o.Size.String() {
		return 0
	}
	return n
}

func readAutomationBucket(ctx context.Context, api *http.Client, token escrowToken, path string, target hostlock.Target) error {
	raw, err := googleHostLockBucket(ctx, api, token, path, target)
	var wire struct {
		Name          string      `json:"name"`
		ProjectNumber json.Number `json:"projectNumber"`
		Generation    json.Number `json:"generation"`
		Created       time.Time   `json:"timeCreated"`
	}
	if err != nil || !escrowDecode(raw, &wire, "name projectNumber generation timeCreated") || wire.Name != target.Bucket || wire.ProjectNumber.String() != target.ProjectNumber || wire.Generation.String() != target.BucketGeneration || wire.Created.Location() != time.UTC || !wire.Created.Equal(target.BucketCreatedAt) || wire.Created.After(walltime.Now()) {
		return hostlock.ErrUnavailable
	}
	return nil
}

func readAutomationLockObject(ctx context.Context, api *http.Client, token escrowToken, path string, target hostlock.Target) (automationLockObject, error) {
	raw, err := googleHostLockObject(ctx, api, token, path, target)
	var wire automationLockObject
	if err != nil || !escrowDecode(raw, &wire, "bucket name generation metageneration size crc32c timeCreated") || wire.Bucket != target.Bucket || wire.Name != target.ObjectName() || !validBootNumber(wire.Generation.String()) || !validBootNumber(wire.Metageneration.String()) || beforeSize(wire) == 0 || wire.Created.Location() != time.UTC || wire.Created.Before(target.BucketCreatedAt) || wire.Created.After(walltime.Now()) {
		return automationLockObject{}, hostlock.ErrUnavailable
	}
	return wire, nil
}
