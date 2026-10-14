// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed disk_growth_storage.py
var sdkGrowthStorageProgram string

type growthStorageTarget struct {
	retentionStorageTarget
	Prefix string `json:"prefix"`
}

func (t growthStorageTarget) valid() bool {
	return t.retentionStorageTarget.valid() && restorePrefixPattern.MatchString(t.Prefix) && !containsDotSegment(t.Prefix)
}

type growthStorageBucket struct {
	Name           string `json:"name"`
	ProjectNumber  string `json:"projectNumber"`
	Generation     string `json:"generation"`
	Metageneration string `json:"metageneration"`
	CreatedAt      string `json:"createdAt"`
}

// A live prefix listing is intentionally separate from retention inventory;
// it says nothing about absent noncurrent or soft-deleted generations.
type growthStorageSnapshot struct {
	growthStorageTarget
	Schema      string              `json:"schema"`
	BucketState growthStorageBucket `json:"observedBucket"`
	Objects     []RestoreObject     `json:"objects"`
}

func parseGrowthStorage(raw []byte, target growthStorageTarget, now time.Time) (growthStorageSnapshot, error) {
	fail := func() (growthStorageSnapshot, error) { return growthStorageSnapshot{}, errGrowthAvailability }
	var s growthStorageSnapshot
	if !target.valid() || !iamValidUTC(now) || decodeVersionJSON(raw, &s) != nil || !growthStorageExactKeys(raw) || s.Schema != "GrowthRecoveryStorageV1" || s.growthStorageTarget != target || s.Objects == nil || len(s.Objects) > restoreMaxCopyObjects {
		return fail()
	}
	b := s.BucketState
	created, valid := retentionTime(b.CreatedAt)
	wantCreated, _ := retentionTime(target.CreatedAt)
	if !valid || !created.Equal(wantCreated) || created.After(now) || b.Name != target.Bucket || b.ProjectNumber != target.ProjectNumber || b.Generation != target.Generation || !validNetworkID(b.Metageneration) {
		return fail()
	}
	for i, o := range s.Objects {
		size, err := strconv.ParseInt(o.Size, 10, 64)
		_, genErr := strconv.ParseUint(o.Generation, 10, 64)
		crc, crcErr := base64.StdEncoding.DecodeString(o.CRC32C)
		if !o.validIn(target.Bucket, target.Prefix) || containsDotSegment(o.Name) || err != nil || size < 0 || strconv.FormatInt(size, 10) != o.Size || genErr != nil || crcErr != nil || len(crc) != 4 || base64.StdEncoding.EncodeToString(crc) != o.CRC32C || !iamValidUTC(o.TimeCreated) || o.TimeCreated.Before(created) || o.TimeCreated.After(now) || (i > 0 && s.Objects[i-1].Name >= o.Name) {
			return fail()
		}
	}
	return s, nil
}

func growthStorageExactKeys(raw []byte) bool {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	allowed := []string{"account", "project", "projectNumber", "bucket", "generation", "createdAt", "prefix", "schema", "observedBucket", "objects", "name", "metageneration", "size", "crc32c", "timeCreated"}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case nil:
			return false
		case map[string]any:
			for k, child := range x {
				if !slices.Contains(allowed, k) || !walk(child) {
					return false
				}
			}
		case []any:
			for _, child := range x {
				if !walk(child) {
					return false
				}
			}
		}
		return true
	}
	return walk(value)
}

func (c *ReadClient) readGrowthStorage(ctx context.Context, runtime sdkRuntime, target growthStorageTarget) (growthStorageSnapshot, error) {
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !target.valid() {
		return growthStorageSnapshot{}, errGrowthAvailability
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: 3 * time.Minute, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	result, err := c.boundary.runSDKGrowthStorage(ctx, request, runtime, target)
	if err != nil || result.Stderr.String() != "" {
		return growthStorageSnapshot{}, errGrowthAvailability
	}
	return parseGrowthStorage(result.Stdout, target, c.clock().UTC())
}
