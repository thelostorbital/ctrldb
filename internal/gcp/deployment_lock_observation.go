// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

// A current lock observation grants no acquisition, takeover or release. It is
// bound to fresh access evidence for the original deployment control bucket.
// Even an expired held lock remains held; callers must not infer abandonment.
type deploymentLockObservation struct {
	scope                  control.DeploymentOwnershipScope
	original               control.BucketDescriptor
	handle                 control.BootstrapLockHandleV2
	exists                 bool
	observedAt, validUntil time.Time
	document               []byte
}

func (v deploymentLockObservation) freshFor(a control.DeploymentApproval, original control.BucketDescriptor, at time.Time) bool {
	return a.ValidAt(at) && v.scope == a.Scope() && v.original == original && len(v.document) > 0 && !at.Before(v.observedAt) && at.Before(v.validUntil)
}

func (c *ReadClient) readDeploymentLockMetadata(ctx context.Context, runtime sdkRuntime, target sdkRecordReadTarget) ([]byte, control.ObjectDescriptor, bool, error) {
	if c == nil || target.Mode != "get" || !target.valid() {
		return nil, control.ObjectDescriptor{}, false, errDeploymentLockInsert
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 16 << 10, StderrLimitBytes: 1024}
	result, err := c.boundary.runSDKRecordRead(ctx, request, runtime, target)
	if err != nil || result.Stderr.String() != "" {
		return nil, control.ObjectDescriptor{}, false, errDeploymentLockInsert
	}
	return parseDeploymentLockMetadata(result.Stdout, target)
}

func parseDeploymentLockMetadata(raw []byte, target sdkRecordReadTarget) ([]byte, control.ObjectDescriptor, bool, error) {
	fail := func() ([]byte, control.ObjectDescriptor, bool, error) {
		return nil, control.ObjectDescriptor{}, false, errDeploymentLockInsert
	}
	descriptor, exists, err := parseObjectDescriptor(raw, target.Bucket, target.Object)
	if err != nil {
		return fail()
	}
	if exists {
		var objects []map[string]json.RawMessage
		if json.Unmarshal(raw, &objects) != nil || len(objects) != 1 || len(objects[0]) != 7 {
			return fail()
		}
		for _, key := range []string{"bucket", "name", "generation", "metageneration", "size", "crc32c_hash", "timeCreated"} {
			if len(objects[0][key]) == 0 || bytes.Equal(bytes.TrimSpace(objects[0][key]), []byte("null")) {
				return fail()
			}
		}
		var rows []objectWireV560
		if descriptor.Size <= 0 || descriptor.Size > 32<<10 || decodeVersionJSON(raw, &rows) != nil || len(rows) != 1 || string(rows[0].Metageneration) != "1" || rows[0].Generation != strconv.FormatUint(uint64(descriptor.Generation), 10) {
			return fail()
		}
	}
	return bytes.Clone(raw), descriptor, exists, nil
}

func (c *ReadClient) observeDeploymentLock(ctx context.Context, runtime sdkRuntime, a control.DeploymentApproval, access deploymentControlAccess) (deploymentLockObservation, error) {
	fail := func() (deploymentLockObservation, error) { return deploymentLockObservation{}, errDeploymentLockInsert }
	if c == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !runtime.matches(c.boundary) {
		return fail()
	}
	started := c.clock().UTC()
	if !access.freshFor(a, access.original, started) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if access.validUntil.Before(until) {
		until = access.validUntil
	}
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	previous := started
	fresh := func() bool {
		at := c.clock().UTC()
		ok := ctx.Err() == nil && !at.Before(previous) && at.Before(until) && access.freshFor(a, access.original, at)
		previous = at
		return ok
	}
	profile, _, err := deploymentControlTarget(a, access.original, started)
	if err != nil {
		return fail()
	}
	plan, when, err := controlPlan(a)
	if err != nil {
		return fail()
	}
	creation, err := plan.ControlBucketRequest(when(started))
	if err != nil {
		return fail()
	}
	var admission struct{ BucketSettingsSHA256 string }
	if json.Unmarshal(access.document, &admission) != nil || !storageSHA256Pattern.MatchString(admission.BucketSettingsSHA256) {
		return fail()
	}
	common, err := c.readControlAccessIdentity(ctx, runtime, a, access, commandContext{account: a.Scope().Account, project: a.Scope().Project})
	if err != nil || !fresh() || common.projectNumber != access.projectNumber {
		return fail()
	}
	readBucket := func() ([]byte, error) {
		raw, err := c.readCreatedControlBucketMetadata(ctx, common, profile.Name)
		if err != nil || !fresh() {
			return nil, errDeploymentLockInsert
		}
		hash, err := compareDeploymentControlBucket(raw, profile, access.original, creation, common.projectNumber, previous)
		if err != nil || hash != admission.BucketSettingsSHA256 {
			return nil, errDeploymentLockInsert
		}
		return raw, nil
	}
	bucketBefore, err := readBucket()
	if err != nil {
		return fail()
	}
	object, err := c.readDeploymentLockObject(ctx, runtime, a, access, common, profile.Name, fresh)
	if err != nil {
		return fail()
	}
	before, after, exists, handle := object.before, object.after, object.exists, object.handle
	bucketAfter, err := readBucket()
	if err != nil {
		return fail()
	}
	final, err := c.readControlAccessIdentity(ctx, runtime, a, access, common)
	if err != nil || final != common || !fresh() {
		return fail()
	}
	raw, err := json.Marshal(struct {
		Schema                                   string
		GuardSHA256                              string `json:"GuardSHA256,omitempty"`
		Scope                                    control.DeploymentOwnershipScope
		Original                                 control.BucketDescriptor
		Exists                                   bool
		Handle                                   control.BootstrapLockHandleV2
		BucketBefore, BucketAfter, Before, After json.RawMessage
		ObservedAt, ValidUntil                   time.Time
	}{"DeploymentCurrentLockV1", access.guardSHA256, a.Scope(), access.original, exists, handle, bucketBefore, bucketAfter, before, after, started, until})
	if err != nil || !fresh() {
		return fail()
	}
	return deploymentLockObservation{a.Scope(), access.original, handle, exists, started, until, raw}, nil
}

// deploymentLockObject is one exact read of the lock object: its metadata,
// the content of that generation, and its unchanged metadata again.
type deploymentLockObject struct {
	before, after json.RawMessage
	exists        bool
	handle        control.BootstrapLockHandleV2
}

// readDeploymentLockObject reads only the lock object under the caller's
// still-valid control access; fresh is checked after every provider call.
// The full observation brackets it with identity and bucket reads.
func (c *ReadClient) readDeploymentLockObject(ctx context.Context, runtime sdkRuntime, a control.DeploymentApproval, access deploymentControlAccess, common commandContext, bucket string, fresh func() bool) (deploymentLockObject, error) {
	fail := func() (deploymentLockObject, error) { return deploymentLockObject{}, errDeploymentLockInsert }
	name, err := control.LockObjectName(a.Scope().Environment)
	if err != nil {
		return fail()
	}
	target := sdkRecordReadTarget{Account: common.account, Project: common.project, Bucket: bucket, Object: name.String(), Mode: "get"}
	before, descriptor, exists, err := c.readCurrentDeploymentLockMetadata(ctx, runtime, target, common.projectNumber)
	if err != nil || !fresh() {
		return fail()
	}
	var handle control.BootstrapLockHandleV2
	if exists {
		if descriptor.TimeCreated.Before(access.original.TimeCreated) || descriptor.TimeCreated.After(c.clock().UTC()) {
			return fail()
		}
		pinned := objectURL(bucket, name.String()) + "#" + strconv.FormatUint(uint64(descriptor.Generation), 10)
		content, err := c.run(ctx, "DeploymentCurrentLockV1", globalArguments(common, "storage", "cat", pinned))
		if err != nil || !fresh() || !descriptor.MatchesContent(content) {
			return fail()
		}
		record, err := control.ParseLockRecordV2(content)
		if err != nil || record.Project != common.project || record.Environment != a.Scope().Environment || (record.State == control.LockStateHeld && !domain.DeploymentWorkflowID(record.WorkflowID)) {
			return fail()
		}
		canonical, err := json.Marshal(record)
		if err != nil || !bytes.Equal(canonical, content) {
			return fail()
		}
		handle = control.BootstrapLockHandleV2{Record: record, Bytes: bytes.Clone(content), SHA256: record.RecordSHA256, Descriptor: control.ProviderDescriptor(descriptor)}
	}
	after, second, stillExists, err := c.readCurrentDeploymentLockMetadata(ctx, runtime, target, common.projectNumber)
	if err != nil || !fresh() || stillExists != exists || second != descriptor {
		return fail()
	}
	return deploymentLockObject{before, after, exists, handle}, nil
}
