// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/control"
	"google.golang.org/api/googleapi"
)

const wipeObjectNameFields = "items(name),nextPageToken"

// WipeRuntimeStore returns the wipe's control-bucket store acting through the
// client's selected Go credentials. The store's account and project must be
// the client's own; it never dispatches the SDK.
func (client *RunClient) WipeRuntimeStore(target WipeRuntimeStoreTarget) (*WipeRuntimeStore, error) {
	if client == nil || client.googleIdentity == nil || target.Account != client.account || target.Project != client.project ||
		!storageBucketNamePattern.MatchString(target.ControlBucket) {
		return nil, storageError(StorageFailureInvalid, "wipe store target")
	}
	if _, err := control.LockObjectName(target.Environment); err != nil {
		return nil, storageError(StorageFailureInvalid, "wipe store environment")
	}
	return &WipeRuntimeStore{
		google: client.googleIdentity, timeout: client.commandTimeout, clock: client.clock,
		account: target.Account, project: target.Project,
		bucket: target.ControlBucket, environment: target.Environment,
	}, nil
}

func (store *WipeRuntimeStore) googleTarget(ctx context.Context) (googleIdentityTarget, error) {
	target := googleIdentityTarget{Account: store.account, Project: store.project}
	if store.projectNumber == "" {
		identity, err := store.google.Read(ctx, target)
		if err != nil {
			return googleIdentityTarget{}, storageError(StorageFailureProcess, "wipe store identity")
		}
		store.projectNumber = identity.ProjectNumber
	}
	target.ProjectNumber = store.projectNumber
	return target, nil
}

func (store *WipeRuntimeStore) bounded(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if ctx == nil || ctx.Err() != nil || store.timeout <= 0 || store.timeout > runCommandTimeout {
		return nil, nil, storageError(StorageFailureInvalid, "wipe store context")
	}
	bounded, cancel := context.WithTimeout(ctx, store.timeout)
	return bounded, cancel, nil
}

// googleList returns the names of live objects under prefix, as the SDK
// listing filtered by a leading-prefix expression did.
func (store *WipeRuntimeStore) googleList(ctx context.Context, prefix string) ([]string, error) {
	fail := func() ([]string, error) { return nil, storageError(StorageFailureProcess, "wipe objects list") }
	bounded, cancel, err := store.bounded(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	target, err := store.googleTarget(bounded)
	if err != nil {
		return nil, err
	}
	api, transport, err := store.google.storageInventoryClient(bounded, target, "/storage/v1/b/"+store.bucket+"/o")
	if err != nil {
		return fail()
	}
	defer store.google.closeIdle()
	names, tokens, token := []string{}, map[string]bool{}, ""
	for {
		call := api.Objects.List(store.bucket).Prefix(prefix).MaxResults(1000).Versions(false).SoftDeleted(false).Fields(wipeObjectNameFields)
		if token != "" {
			call = call.PageToken(token)
		}
		_, err := call.Context(bounded).Do()
		page, err := inventoryPage(transport, err)
		if err != nil || !onlyKeys(page, "items", "nextPageToken") {
			return fail()
		}
		items := []any{}
		if raw, present := page["items"]; present {
			var ok bool
			if items, ok = raw.([]any); !ok {
				return fail()
			}
		}
		for _, value := range items {
			object, ok := value.(map[string]any)
			name, isName := object["name"].(string)
			if !ok || len(object) != 1 || !isName || name == "" {
				return fail()
			}
			names = append(names, name)
		}
		if len(names) > maxWipeStoreObjects {
			return nil, storageError(StorageFailureSchema, "wipe object listing")
		}
		next, isText := page["nextPageToken"].(string)
		if _, present := page["nextPageToken"]; present && (!isText || next == "") {
			return fail()
		}
		if next == "" {
			return names, nil
		}
		if len(next) > 4096 || tokens[next] {
			return fail()
		}
		tokens[next] = true
		token = next
	}
}

// googleDescribe reads the current object's metadata in the SDK's projection
// so the unchanged descriptor parser decides existence and identity.
func (store *WipeRuntimeStore) googleDescribe(ctx context.Context, name string) ([]byte, error) {
	bounded, cancel, err := store.bounded(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	target, err := store.googleTarget(bounded)
	if err != nil {
		return nil, err
	}
	raw, err := store.google.currentRecordMetadata(bounded, target, store.bucket, name)
	if err != nil {
		return nil, storageError(StorageFailureProcess, "wipe object describe")
	}
	return raw, nil
}

// googleMedia reads exactly the described generation.
func (store *WipeRuntimeStore) googleMedia(ctx context.Context, name string, generation int64) ([]byte, error) {
	bounded, cancel, err := store.bounded(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	target, err := store.googleTarget(bounded)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	media := googleObjectMediaTarget{Identity: target, Bucket: store.bucket, Object: name, Generation: generation}
	if store.google.objectMedia(bounded, media, &boundedWriter{w: &out, remaining: storageStdoutLimit}, store.timeout) != nil || bounded.Err() != nil {
		return nil, storageError(StorageFailureProcess, "wipe object read")
	}
	return out.Bytes(), nil
}

// googleCreate uploads a new record only if no live object has the name. A
// failed precondition keeps its own kind, as the SDK's HTTP 412 did.
func (store *WipeRuntimeStore) googleCreate(ctx context.Context, name string, content []byte) error {
	bounded, cancel, err := store.bounded(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	if !storageObjectNamePattern.MatchString(name) || strings.Contains(name, "..") {
		return storageError(StorageFailureUnauthorized, "wipe object create")
	}
	var checksum [4]byte
	binary.BigEndian.PutUint32(checksum[:], control.DescribeContent(content).CRC32C)
	write := deploymentObjectWrite{Account: store.account, Project: store.project, Bucket: store.bucket, Object: name, ExpectedGeneration: 0,
		Content: bytes.Clone(content), CRC32C: base64.StdEncoding.EncodeToString(checksum[:])}
	_, err = store.google.insertObjectWrite(bounded, write, "control")
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) && apiErr.Code == http.StatusPreconditionFailed {
		return &StorageError{kind: StorageFailurePrecondition, source: "wipe object create"}
	}
	if err != nil {
		return &StorageError{kind: StorageFailureProcess, source: "wipe object create"}
	}
	return nil
}
