// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed bucket_name_inventory.py
var sdkBucketNameInventoryProgram string

type bucketNameInventoryTarget struct {
	Account       string `json:"account"`
	Project       string `json:"project"`
	ProjectNumber string `json:"projectNumber"`
	Name          string `json:"name"`
}

func (t bucketNameInventoryTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && iamUniqueIDPattern.MatchString(t.ProjectNumber) && storageBucketNamePattern.MatchString(t.Name)
}

// This observation is project-local absence only. It is neither a reservation
// of the globally unique name nor creation, cleanup or adoption authority.
type bucketNameAbsence struct {
	target                 bucketNameInventoryTarget
	observedAt, validUntil time.Time
	document               []byte
}

func (o bucketNameAbsence) freshFor(t bucketNameInventoryTarget, at time.Time) bool {
	return t.valid() && o.target == t && len(o.document) > 0 && !at.Before(o.observedAt) && at.Before(o.validUntil)
}
func (o bucketNameAbsence) JSON() []byte { return bytes.Clone(o.document) }

func parseBucketNameAbsence(raw []byte, target bucketNameInventoryTarget) error {
	var w struct {
		bucketNameInventoryTarget
		Schema      string            `json:"schema"`
		Live        []json.RawMessage `json:"live"`
		SoftDeleted []json.RawMessage `json:"softDeleted"`
	}
	if !target.valid() || len(raw) > 64<<10 || decodeProviderJSON(raw, &w, false) != nil || !backupAuditExactJSON(raw, "schema account project projectNumber name live softDeleted") || w.Schema != "BucketNameInventoryV1" || w.bucketNameInventoryTarget != target || w.Live == nil || w.SoftDeleted == nil || len(w.Live) != 0 || len(w.SoftDeleted) != 0 {
		return storageError(StorageFailureIdentity, "bucket name absence")
	}
	return nil
}

func (c *ReadClient) observeBucketNameAbsence(ctx context.Context, target bucketNameInventoryTarget) (bucketNameAbsence, error) {
	fail := func() (bucketNameAbsence, error) {
		return bucketNameAbsence{}, storageError(StorageFailureIdentity, "bucket name absence")
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !target.valid() {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: target.Account, project: target.Project})
	if err != nil || common.projectNumber != target.ProjectNumber {
		return fail()
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 64 << 10, StderrLimitBytes: readStderrLimit}
	runtime, err := discoverSDKRuntime(ctx, c.boundary, request)
	if err != nil {
		return fail()
	}
	previous := started
	var document []byte
	for i := 0; i < 2; i++ {
		at := c.clock().UTC()
		if ctx.Err() != nil || at.Before(previous) || !at.Before(until) {
			return fail()
		}
		previous = at
		result, err := c.boundary.runSDKBucketNameInventory(ctx, request, runtime, target)
		if err != nil || result.Stderr.String() != "" || parseBucketNameAbsence(result.Stdout, target) != nil {
			return fail()
		}
		document = bytes.Clone(result.Stdout)
	}
	final, _, err := c.readIdentity(ctx, common)
	ended := c.clock().UTC()
	if err != nil || final != common || ctx.Err() != nil || ended.Before(previous) || !ended.Before(until) {
		return fail()
	}
	return bucketNameAbsence{target, started, until, document}, nil
}
