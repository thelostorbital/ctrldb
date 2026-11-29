// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed restore_storage.py
var sdkRestoreStorageProgram string

var errRestoreStorage = errors.New("restore storage read or copy refused or uncertain; preserve records and investigate")

var (
	restorePrefixPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,510}/$`)
	restoreObjectPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
	restoreGenerationPattern = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	restoreCopyBucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}-ctrldb-rst[0-9a-f]{8}$`)
	restoreMemberPattern     = regexp.MustCompile(`^serviceAccount:ctrldb-(test-)?rst-[0-9a-f]{8}@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$`)
	restoreLabelPattern      = regexp.MustCompile(`^[a-z0-9_-]{1,63}$`)
)

// restoreStorageTarget is one fixed request of restore_storage.py.
type restoreStorageTarget struct {
	Account     string            `json:"account"`
	Project     string            `json:"project"`
	Kind        string            `json:"kind"`
	Bucket      string            `json:"bucket"`
	Prefix      string            `json:"prefix"`
	Name        string            `json:"name,omitempty"`
	Generation  string            `json:"generation,omitempty"`
	Destination string            `json:"destination,omitempty"`
	Location    string            `json:"location,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Member      string            `json:"member,omitempty"`
}

func (t restoreStorageTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) {
		return false
	}
	switch t.Kind {
	case "bucket":
		if !restoreCopyBucketPattern.MatchString(t.Bucket) || !teardownRegionPattern.MatchString(t.Location) || len(t.Labels) == 0 || len(t.Labels) > 8 || t.Prefix != "" || t.Name != "" || t.Generation != "" || t.Destination != "" || t.Member != "" {
			return false
		}
		for k, v := range t.Labels {
			if !restoreLabelPattern.MatchString(k) || !restoreLabelPattern.MatchString(v) {
				return false
			}
		}
		return true
	case "grant":
		return restoreCopyBucketPattern.MatchString(t.Bucket) && restoreMemberPattern.MatchString(t.Member) && strings.HasSuffix(t.Member, "@"+t.Project+".iam.gserviceaccount.com") && t.Prefix == "" && t.Name == "" && t.Generation == "" && t.Destination == "" && t.Location == "" && len(t.Labels) == 0
	}
	if t.Location != "" || len(t.Labels) != 0 || t.Member != "" {
		return false
	}
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !storageBucketNamePattern.MatchString(t.Bucket) || !restorePrefixPattern.MatchString(t.Prefix) || containsDotSegment(t.Prefix) {
		return false
	}
	inside := len(t.Name) <= 1024 && restoreObjectPattern.MatchString(t.Name) && strings.HasPrefix(t.Name, t.Prefix) && !containsDotSegment(t.Name)
	switch t.Kind {
	case "objects":
		return t.Name == "" && t.Generation == "" && t.Destination == ""
	case "object":
		return inside && restoreGenerationPattern.MatchString(t.Generation) && t.Destination == ""
	case "copy":
		return inside && restoreGenerationPattern.MatchString(t.Generation) && storageBucketNamePattern.MatchString(t.Destination) && t.Destination != t.Bucket
	}
	return false
}

func containsDotSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == ".." {
			return true
		}
	}
	return false
}

// RestoreObject is one object generation as the provider reports it.
type RestoreObject struct {
	Bucket      string    `json:"bucket"`
	Name        string    `json:"name"`
	Size        string    `json:"size"`
	CRC32C      string    `json:"crc32c"`
	Generation  string    `json:"generation"`
	TimeCreated time.Time `json:"timeCreated"`
}

type restoreStorageReply struct {
	restoreStorageTarget
	Created json.RawMessage `json:"created,omitempty"`
	Policy  json.RawMessage `json:"policy,omitempty"`
	Schema  string          `json:"schema"`
	Objects []RestoreObject `json:"objects"`
	Object  *RestoreObject  `json:"object"`
	Content string          `json:"content"`
	Copy    *RestoreObject  `json:"copy"`
}

func (o RestoreObject) validIn(bucket, prefix string) bool {
	return o.Bucket == bucket && strings.HasPrefix(o.Name, prefix) && len(o.Name) <= 1024 && restoreObjectPattern.MatchString(o.Name) && restoreGenerationPattern.MatchString(o.Generation) && o.CRC32C != "" && !o.TimeCreated.IsZero() && (o.Size == "0" || restoreGenerationPattern.MatchString(o.Size))
}

// listRestoreObjects reads every live object under one backup prefix.
func (c *ReadClient) listRestoreObjects(ctx context.Context, runtime sdkRuntime, account, project, bucket, prefix string) ([]RestoreObject, error) {
	target := restoreStorageTarget{Account: account, Project: project, Kind: "objects", Bucket: bucket, Prefix: prefix}
	reply, err := c.restoreStorage(ctx, runtime, target)
	if err != nil {
		return nil, err
	}
	for i, o := range reply.Objects {
		if !o.validIn(bucket, prefix) || (i > 0 && reply.Objects[i-1].Name >= o.Name) {
			return nil, errRestoreStorage
		}
	}
	return reply.Objects, nil
}

// readRestoreObject reads one small object of an exact generation.
func (c *ReadClient) readRestoreObject(ctx context.Context, runtime sdkRuntime, account, project, bucket, prefix string, o RestoreObject) ([]byte, error) {
	target := restoreStorageTarget{Account: account, Project: project, Kind: "object", Bucket: bucket, Prefix: prefix, Name: o.Name, Generation: o.Generation}
	reply, err := c.restoreStorage(ctx, runtime, target)
	if err != nil || reply.Object == nil || *reply.Object != o {
		return nil, errRestoreStorage
	}
	data, err := base64.StdEncoding.DecodeString(reply.Content)
	if err != nil {
		return nil, errRestoreStorage
	}
	return data, nil
}

func (c *ReadClient) restoreStorage(ctx context.Context, runtime sdkRuntime, target restoreStorageTarget) (restoreStorageReply, error) {
	var reply restoreStorageReply
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || !target.valid() || (target.Kind != "objects" && target.Kind != "object") {
		return reply, errRestoreStorage
	}
	var stdout []byte
	if c.googleIdentity != nil {
		raw, err := c.googleIdentity.restoreStorage(ctx, target)
		if err != nil {
			return restoreStorageReply{}, errRestoreStorage
		}
		stdout = raw
	} else {
		request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
		result, err := c.boundary.runSDKRestoreStorage(ctx, request, runtime, target)
		if err != nil || result.Stderr.String() != "" {
			return restoreStorageReply{}, errRestoreStorage
		}
		stdout = result.Stdout
	}
	if decodeProviderJSON(stdout, &reply, false) != nil || reply.Schema != "RestoreStorageV1" || !sameRestoreTarget(reply.restoreStorageTarget, target) {
		return restoreStorageReply{}, errRestoreStorage
	}
	return reply, nil
}

// mutateRestoreStorage dispatches one restore storage mutation (bucket
// creation or the restore identity's grant) and returns its raw response for
// the operation records. It is never retried.
func (c *ReadClient) mutateRestoreStorage(ctx context.Context, runtime sdkRuntime, target restoreStorageTarget) ([]byte, restoreStorageReply, error) {
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || (target.Kind != "bucket" && target.Kind != "grant") || !target.valid() {
		return nil, restoreStorageReply{}, errRestoreStorage
	}
	raw, err := c.restoreStorageMutation(ctx, runtime, target)
	var reply restoreStorageReply
	if err != nil || decodeProviderJSON(raw, &reply, false) != nil || reply.Schema != "RestoreStorageV1" || !sameRestoreTarget(reply.restoreStorageTarget, target) || (target.Kind == "bucket") != (len(reply.Created) != 0) || (target.Kind == "grant") != (len(reply.Policy) != 0) {
		return raw, restoreStorageReply{}, errRestoreStorage
	}
	return raw, reply, nil
}

func sameRestoreTarget(a, b restoreStorageTarget) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Equal(left, right)
}

// copyRestoreObject dispatches one create-only server-side copy of an exact
// source generation into the operation's bucket. It is never retried.
func (c *ReadClient) copyRestoreObject(ctx context.Context, runtime sdkRuntime, target restoreStorageTarget) ([]byte, RestoreObject, error) {
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil || target.Kind != "copy" || !target.valid() {
		return nil, RestoreObject{}, errRestoreStorage
	}
	raw, err := c.restoreStorageMutation(ctx, runtime, target)
	var reply restoreStorageReply
	if err != nil || decodeProviderJSON(raw, &reply, false) != nil || reply.Schema != "RestoreStorageV1" || !sameRestoreTarget(reply.restoreStorageTarget, target) || reply.Copy == nil || !reply.Copy.validIn(target.Destination, target.Prefix) || reply.Copy.Name != target.Name {
		return raw, RestoreObject{}, errRestoreStorage
	}
	return raw, *reply.Copy, nil
}

// restoreStorageMutation dispatches one bucket creation, grant or copy through
// the official client under explicit ADC, or the legacy program otherwise.
func (c *ReadClient) restoreStorageMutation(ctx context.Context, runtime sdkRuntime, target restoreStorageTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.googleIdentity.restoreStorage(ctx, target)
	}
	return c.boundary.copyRestoreObject(ctx, runtime, target)
}
