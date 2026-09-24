// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
)

//go:embed deployment_lock_insert.py
var deploymentLockInsertProgram string

var errDeploymentLockInsert = errors.New("deployment lock write outcome unknown; preserve original response and investigate before retrying")

// Closed transport, not an ownership admission port. Its caller must establish
// approval, original bucket custody/exclusivity, current permissions, spending,
// cleanup readiness and durable intent before dispatch. Generation zero creates
// only an absent live object; positive generations condition replacement.
// No arbitrary record, ACL, retention, delete, or resumable-upload input exists.
type sdkDeploymentLockInsertTarget struct {
	Account            string `json:"account"`
	Project            string `json:"project"`
	Bucket             string `json:"bucket"`
	Object             string `json:"object"`
	ExpectedGeneration uint64 `json:"expectedGeneration"`
	Content            []byte `json:"content"`
}

func (t sdkDeploymentLockInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !storageBucketNamePattern.MatchString(t.Bucket) || t.ExpectedGeneration > math.MaxInt64 || len(t.Content) == 0 || len(t.Content) > 32<<10 {
		return false
	}
	r, err := control.ParseLockRecordV2(t.Content)
	if err != nil || r.Project != t.Project {
		return false
	}
	name, err := control.LockObjectName(r.Environment)
	if err != nil || t.Object != name.String() {
		return false
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, t.Content) {
		return false
	}
	if r.State == control.LockStateReleased {
		return t.ExpectedGeneration > 0
	}
	return r.State == control.LockStateHeld && r.WorkflowID == domain.ProvisioningWorkflowID && r.Holder != nil && r.Holder.Account == t.Account && r.Holder.Impersonated == ""
}

func (t sdkDeploymentLockInsertTarget) requestJSON() ([]byte, error) {
	if !t.valid() {
		return nil, errDeploymentLockInsert
	}
	var checksum [4]byte
	binary.BigEndian.PutUint32(checksum[:], control.DescribeContent(t.Content).CRC32C)
	return json.Marshal(struct {
		sdkDeploymentLockInsertTarget
		CRC32C string `json:"crc32c"`
	}{t, base64.StdEncoding.EncodeToString(checksum[:])})
}

// This validates the direct response only. Callers must preserve that response
// durably and independently read the exact returned generation. It does not
// establish bucket custody or turn a later describe result into creation proof.
func parseDeploymentLockSubmission(raw []byte, target sdkDeploymentLockInsertTarget, dispatched, received time.Time) (control.ObjectDescriptor, error) {
	fail := func() (control.ObjectDescriptor, error) { return control.ObjectDescriptor{}, errDeploymentLockInsert }
	if !target.valid() {
		return fail()
	}
	return parseDeploymentObjectSubmission(raw, target.Bucket, target.Object, target.ExpectedGeneration, target.Content, dispatched, received)
}

// Parse only the original bounded upload response. Callers validate their closed
// request type first and independently verify current generation and content.
func parseDeploymentObjectSubmission(raw []byte, bucket, object string, expected uint64, content []byte, dispatched, received time.Time) (control.ObjectDescriptor, error) {
	fail := func() (control.ObjectDescriptor, error) { return control.ObjectDescriptor{}, errDeploymentLockInsert }
	if !iamValidUTC(dispatched) || !iamValidUTC(received) || received.Before(dispatched) || received.Sub(dispatched) > 30*time.Second || len(raw) > 16<<10 {
		return fail()
	}
	var fields map[string]json.RawMessage
	if decodeProviderJSON(raw, &fields, false) != nil || len(fields) != 8 {
		return fail()
	}
	for _, key := range []string{"bucket", "name", "generation", "metageneration", "size", "crc32c", "timeCreated", "contentType"} {
		if len(fields[key]) == 0 || bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
			return fail()
		}
	}
	var w struct {
		Bucket         string `json:"bucket"`
		Name           string `json:"name"`
		Generation     string `json:"generation"`
		Metageneration string `json:"metageneration"`
		Size           string `json:"size"`
		CRC32C         string `json:"crc32c"`
		Created        string `json:"timeCreated"`
		ContentType    string `json:"contentType"`
	}
	if decodeProviderJSON(raw, &w, false) != nil || w.Bucket != bucket || w.Name != object || w.ContentType != "application/json" || w.Metageneration != "1" {
		return fail()
	}
	generation, err := strconv.ParseInt(w.Generation, 10, 64)
	size, sizeErr := strconv.ParseInt(w.Size, 10, 64)
	checksum, crcErr := base64.StdEncoding.DecodeString(w.CRC32C)
	created, timeErr := time.Parse(time.RFC3339Nano, w.Created)
	if err != nil || generation <= 0 || uint64(generation) == expected || strconv.FormatInt(generation, 10) != w.Generation || sizeErr != nil || strconv.FormatInt(size, 10) != w.Size || crcErr != nil || len(checksum) != 4 || base64.StdEncoding.EncodeToString(checksum) != w.CRC32C || timeErr != nil || !iamValidUTC(created) || created.Before(dispatched) || created.After(received) {
		return fail()
	}
	descriptor := control.ObjectDescriptor{Generation: control.Generation(generation), Size: size, CRC32C: binary.BigEndian.Uint32(checksum), TimeCreated: created.UTC()}
	if !descriptor.MatchesContent(content) {
		return fail()
	}
	return descriptor, nil
}
