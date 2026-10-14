// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed retention_storage.py
var sdkRetentionStorageProgram string
var errRetention = errors.New("retention preview unavailable; preserve backups and investigate incomplete evidence")

type retentionStorageTarget struct {
	Account            string `json:"account"`
	Project            string `json:"project"`
	ProjectNumber      string `json:"projectNumber"`
	Bucket             string `json:"bucket"`
	Generation         string `json:"generation"`
	CreatedAt          string `json:"createdAt"`
	RequireSoftDeleted bool   `json:"requireSoftDeleted,omitempty"`
}

func (t retentionStorageTarget) valid() bool {
	at, e := time.Parse(time.RFC3339Nano, t.CreatedAt)
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && teardownDecimalID.MatchString(t.ProjectNumber) && storageBucketNamePattern.MatchString(t.Bucket) && validNetworkID(t.Generation) && e == nil && !at.IsZero() && strings.HasSuffix(t.CreatedAt, "Z")
}

type retentionBucketPolicy struct {
	RetentionPeriod string `json:"retentionPeriod,omitempty"`
	EffectiveTime   string `json:"effectiveTime,omitempty"`
	IsLocked        bool   `json:"isLocked,omitempty"`
}
type retentionObjectPolicy struct {
	Mode            string `json:"mode,omitempty"`
	RetainUntilTime string `json:"retainUntilTime,omitempty"`
}
type retentionBucket struct {
	Name                   string                `json:"name"`
	Generation             string                `json:"generation"`
	ProjectNumber          string                `json:"projectNumber"`
	Metageneration         string                `json:"metageneration"`
	CreatedAt              string                `json:"createdAt"`
	Location               string                `json:"location"`
	StorageClass           string                `json:"storageClass"`
	Versioning             bool                  `json:"versioning"`
	SoftDeleteSeconds      string                `json:"softDeleteSeconds"`
	RetentionPolicy        retentionBucketPolicy `json:"retentionPolicy"`
	ObjectRetentionEnabled bool                  `json:"objectRetentionEnabled"`
}
type retentionObject struct {
	Name                    string                `json:"name"`
	Size                    string                `json:"size"`
	CRC32C                  string                `json:"crc32c"`
	Generation              string                `json:"generation"`
	Metageneration          string                `json:"metageneration"`
	TimeCreated             string                `json:"timeCreated"`
	StorageClass            string                `json:"storageClass"`
	TimeDeleted             string                `json:"timeDeleted"`
	SoftDeleteTime          string                `json:"softDeleteTime"`
	HardDeleteTime          string                `json:"hardDeleteTime"`
	RetentionExpirationTime string                `json:"retentionExpirationTime"`
	TemporaryHold           bool                  `json:"temporaryHold"`
	EventBasedHold          bool                  `json:"eventBasedHold"`
	Retention               retentionObjectPolicy `json:"retention"`
}
type retentionStorage struct {
	retentionStorageTarget
	Schema              string            `json:"schema"`
	BucketState         retentionBucket   `json:"observedBucket"`
	Objects             []retentionObject `json:"objects"`
	SoftDeletedComplete bool              `json:"softDeletedComplete"`
}

func retentionTime(value string) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339Nano, value)
	return at, err == nil && !at.IsZero() && strings.HasSuffix(value, "Z")
}
func (o retentionObject) live() bool { return o.TimeDeleted == "" && o.SoftDeleteTime == "" }
func (o retentionObject) held(at time.Time) bool {
	if o.TemporaryHold || o.EventBasedHold {
		return true
	}
	for _, value := range []string{o.RetentionExpirationTime, o.Retention.RetainUntilTime} {
		if value != "" {
			until, _ := retentionTime(value)
			if at.Before(until) {
				return true
			}
		}
	}
	return false
}
func parseRetentionStorage(raw []byte, t retentionStorageTarget, now time.Time) (retentionStorage, error) {
	fail := func() (retentionStorage, error) { return retentionStorage{}, errRetention }
	var s retentionStorage
	if !t.valid() || now.IsZero() || len(raw) > readStdoutLimit || decodeVersionJSON(raw, &s) != nil || s.Schema != "RetentionStorageV1" || s.retentionStorageTarget != t || s.Objects == nil || len(s.Objects) > 10000 {
		return fail()
	}
	b := s.BucketState
	created, ok := retentionTime(b.CreatedAt)
	expected, _ := retentionTime(t.CreatedAt)
	soft, e := strconv.ParseInt(b.SoftDeleteSeconds, 10, 64)
	if !ok || !created.Equal(expected) || created.After(now) || b.Name != t.Bucket || b.Generation != t.Generation || b.ProjectNumber != t.ProjectNumber || !validNetworkID(b.Metageneration) || !teardownRegionPattern.MatchString(b.Location) || b.StorageClass != "STANDARD" || e != nil || soft < 0 || strconv.FormatInt(soft, 10) != b.SoftDeleteSeconds || s.SoftDeletedComplete != (soft > 0 || t.RequireSoftDeleted) {
		return fail()
	}
	if b.RetentionPolicy != (retentionBucketPolicy{}) {
		at, valid := retentionTime(b.RetentionPolicy.EffectiveTime)
		if !valid || at.After(now) || !validNetworkID(b.RetentionPolicy.RetentionPeriod) {
			return fail()
		}
	}
	seen, live := map[string]bool{}, map[string]bool{}
	var previous retentionObject
	for i, o := range s.Objects {
		size, err := strconv.ParseInt(o.Size, 10, 64)
		crc, ce := base64.StdEncoding.DecodeString(o.CRC32C)
		at, valid := retentionTime(o.TimeCreated)
		if o.Name == "" || len(o.Name) > 1024 || strings.ContainsFunc(o.Name, unicode.IsControl) || size < 0 || err != nil || strconv.FormatInt(size, 10) != o.Size || ce != nil || len(crc) != 4 || base64.StdEncoding.EncodeToString(crc) != o.CRC32C || !validNetworkID(o.Generation) || !validNetworkID(o.Metageneration) || !valid || at.Before(created) || at.After(now) || !slices.Contains([]string{"STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"}, o.StorageClass) {
			return fail()
		}
		key := o.Name + "/" + o.Generation
		if seen[key] || (o.live() && live[o.Name]) {
			return fail()
		}
		seen[key] = true
		if o.live() {
			live[o.Name] = true
		}
		if i > 0 {
			prev, _ := strconv.ParseUint(previous.Generation, 10, 64)
			gen, _ := strconv.ParseUint(o.Generation, 10, 64)
			if previous.Name > o.Name || (previous.Name == o.Name && prev >= gen) {
				return fail()
			}
		}
		previous = o
		for _, value := range []string{o.TimeDeleted, o.SoftDeleteTime, o.HardDeleteTime, o.RetentionExpirationTime, o.Retention.RetainUntilTime} {
			if value != "" {
				point, valid := retentionTime(value)
				if !valid || point.Before(at) {
					return fail()
				}
			}
		}
		if (o.SoftDeleteTime != "") != (o.HardDeleteTime != "") || (o.SoftDeleteTime != "" && !s.SoftDeletedComplete) {
			return fail()
		}
		if o.SoftDeleteTime != "" {
			start, _ := retentionTime(o.SoftDeleteTime)
			end, _ := retentionTime(o.HardDeleteTime)
			if start.After(now) || !end.After(start) {
				return fail()
			}
		}
		if o.TimeDeleted != "" {
			deleted, _ := retentionTime(o.TimeDeleted)
			if deleted.After(now) {
				return fail()
			}
		}
		if o.Retention != (retentionObjectPolicy{}) && (!slices.Contains([]string{"Locked", "Unlocked"}, o.Retention.Mode) || o.Retention.RetainUntilTime == "") {
			return fail()
		}
	}
	return s, nil
}
func (c *ReadClient) readRetentionStorage(ctx context.Context, runtime sdkRuntime, target retentionStorageTarget) (retentionStorage, error) {
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || !target.valid() {
		return retentionStorage{}, errRetention
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: 3 * time.Minute, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	result, err := c.boundary.runSDKRetentionStorage(ctx, request, runtime, target)
	if err != nil || result.Stderr.String() != "" {
		return retentionStorage{}, errRetention
	}
	return parseRetentionStorage(result.Stdout, target, c.clock().UTC())
}
