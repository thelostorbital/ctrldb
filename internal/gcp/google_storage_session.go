// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

// The bootstrap storage session's operations through the official storage
// client. Each sends the request the pinned CLI's storage command sent, once,
// without retry; reads feed the existing typed parsers. Nothing falls back
// to the CLI or to the embedded SDK transport.

var errGoogleStorageSession = errors.New("google storage session operation refused or incomplete")

const storageSessionBucketFields = "name,location,projectNumber,generation,metageneration,timeCreated,storageClass,iamConfiguration(uniformBucketLevelAccess(enabled),publicAccessPrevention),versioning(enabled),retentionPolicy(retentionPeriod,isLocked),lifecycle,softDeletePolicy(retentionDurationSeconds,effectiveTime)"

// googleCall runs one official-client operation for the session: the
// trusted-clock check before every mutation, the command timeout, and the
// CLI's failure classes (a failed precondition of an upload or retention
// change stays a precondition failure; everything else is a process failure).
func (session *StorageSession) googleCall(ctx context.Context, source storageOperation, op func(context.Context, googleIdentityTarget) ([]byte, error)) ([]byte, error) {
	if ctx == nil {
		return nil, storageError(StorageFailureInvalid, string(source))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, mutating := mutatingOperations[source]; mutating {
		if err := session.fresh(); err != nil {
			return nil, err
		}
	}
	client := session.client
	if client.commandTimeout <= 0 || client.commandTimeout > storageStepTimeout {
		return nil, storageError(StorageFailureInvalid, string(source))
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: session.account, Project: session.project}
	if session.projectNumber == "" {
		identity, err := client.googleIdentity.Read(bounded, target)
		if err != nil {
			return nil, &StorageError{kind: StorageFailureProcess, source: string(source)}
		}
		session.projectNumber = identity.ProjectNumber
	}
	target.ProjectNumber = session.projectNumber
	raw, err := op(bounded, target)
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) && apiErr.Code == http.StatusPreconditionFailed &&
		(source == opUploadCreateOnly || source == opUploadCAS || source == opRetention || source == opLockRetention) {
		return nil, &StorageError{kind: StorageFailurePrecondition, source: string(source)}
	}
	if err != nil || bounded.Err() != nil {
		return nil, &StorageError{kind: StorageFailureProcess, source: string(source)}
	}
	return raw, nil
}

func (r *googleIdentityReader) storageSessionAPI(ctx context.Context, target googleIdentityTarget, guard *googleRunGuardHTTP) (*storage.Service, error) {
	guard.host = "storage.googleapis.com"
	hc, logger, err := r.runBootstrapAPI(ctx, target, guard)
	if err != nil {
		return nil, err
	}
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		r.closeIdle()
		return nil, errGoogleStorageSession
	}
	return api, nil
}

// storageBucket reads one bucket. A missing bucket, or one owned by another
// project, is absent, as the CLI's project-scoped filtered list reported it.
func (r *googleIdentityReader) storageBucket(ctx context.Context, target googleIdentityTarget, name string) ([]byte, error) {
	path := "/storage/v1/b/" + name
	guard := &googleRunGuardHTTP{allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodGet && p == path && runPlainQuery(q, "fields") && q.Get("fields") == storageSessionBucketFields
	}}
	api, err := r.storageSessionAPI(ctx, target, guard)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	_, err = api.Buckets.Get(name).Fields(googleapi.Field(storageSessionBucketFields)).Context(ctx).Do()
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) && apiErr.Code == http.StatusNotFound && guard.status == http.StatusNotFound {
		return []byte("null"), nil
	}
	if err != nil || guard.raw == nil {
		return nil, errGoogleStorageSession
	}
	return guard.raw, nil
}

// googleBucketState maps the provider bucket onto the CLI's bucket fields and
// the unchanged typed state conversion.
func googleBucketState(raw []byte, expectedName, projectNumber string) (control.BucketState, bool, error) {
	if string(raw) == "null" {
		return control.BucketState{}, false, nil
	}
	var bucket struct {
		Name             string `json:"name"`
		Location         string `json:"location"`
		ProjectNumber    string `json:"projectNumber"`
		Generation       string `json:"generation"`
		Metageneration   string `json:"metageneration"`
		TimeCreated      string `json:"timeCreated"`
		StorageClass     string `json:"storageClass"`
		IamConfiguration *struct {
			UniformBucketLevelAccess *struct {
				Enabled *bool `json:"enabled"`
			} `json:"uniformBucketLevelAccess"`
			PublicAccessPrevention string `json:"publicAccessPrevention"`
		} `json:"iamConfiguration"`
		Versioning *struct {
			Enabled *bool `json:"enabled"`
		} `json:"versioning"`
		RetentionPolicy *struct {
			RetentionPeriod string `json:"retentionPeriod"`
			IsLocked        *bool  `json:"isLocked"`
		} `json:"retentionPolicy"`
		Lifecycle        *lifecycleWireV560  `json:"lifecycle"`
		SoftDeletePolicy *softDeleteWireV560 `json:"softDeletePolicy"`
	}
	if decodeNetworkProviderJSON(raw, &bucket) != nil {
		return control.BucketState{}, false, storageError(StorageFailureSchema, "bucket JSON")
	}
	if bucket.ProjectNumber != projectNumber {
		return control.BucketState{}, false, nil
	}
	if bucket.Name != expectedName || bucket.Name == "" || bucket.Location == "" {
		return control.BucketState{}, false, storageError(StorageFailureSchema, "bucket identity")
	}
	wire := bucketWireV560{Name: bucket.Name, Location: bucket.Location, Generation: json.Number(bucket.Generation),
		Metageneration: json.Number(bucket.Metageneration), CreationTime: bucket.TimeCreated, DefaultStorageClass: bucket.StorageClass,
		LifecycleConfig: bucket.Lifecycle, SoftDeletePolicy: bucket.SoftDeletePolicy}
	if bucket.IamConfiguration != nil {
		wire.PublicAccessPrevention = bucket.IamConfiguration.PublicAccessPrevention
		if bucket.IamConfiguration.UniformBucketLevelAccess != nil {
			wire.UniformBucketLevelAccess = bucket.IamConfiguration.UniformBucketLevelAccess.Enabled
		}
	}
	if bucket.Versioning != nil {
		wire.VersioningEnabled = bucket.Versioning.Enabled
	}
	if bucket.RetentionPolicy != nil {
		wire.RetentionPeriod, wire.RetentionPolicyIsLocked = json.Number(bucket.RetentionPolicy.RetentionPeriod), bucket.RetentionPolicy.IsLocked
	}
	state, err := bucketStateFromWire(wire)
	if err != nil {
		return control.BucketState{}, false, err
	}
	return state, true, nil
}

// storageBucketInsert is `storage buckets create` with the session's fixed
// flags. It returns the original insert response, also alongside the error
// when the provider answered and the call then failed (cancellation or
// deadline after the response): it is the creation evidence either way.
func (r *googleIdentityReader) storageBucketInsert(ctx context.Context, target googleIdentityTarget, bucket *storage.Bucket, expect []byte) ([]byte, error) {
	guard := &googleRunGuardHTTP{expect: expect, keepLate: true, allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodPost && p == "/storage/v1/b" && runPlainQuery(q, "project", "fields") && q.Get("project") == target.Project && q.Get("fields") == storageSessionBucketFields
	}}
	api, err := r.storageSessionAPI(ctx, target, guard)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	noteProviderMutation("storage")
	_, err = api.Buckets.Insert(target.Project, bucket).Fields(googleapi.Field(storageSessionBucketFields)).Context(ctx).Do()
	if guard.raw == nil {
		if err == nil {
			err = errGoogleStorageSession
		}
		return nil, err
	}
	return guard.raw, err
}

func storageSessionBucketDocument(identity control.BucketIdentity, operationID string, softDeleteSeconds int64) (*storage.Bucket, []byte, error) {
	bucket := &storage.Bucket{Name: identity.Name, Location: identity.Location, StorageClass: "STANDARD",
		IamConfiguration: &storage.BucketIamConfiguration{UniformBucketLevelAccess: &storage.BucketIamConfigurationUniformBucketLevelAccess{Enabled: true}, PublicAccessPrevention: "enforced"},
		Labels:           map[string]string{"ctrldb-operation": operationID}}
	document := map[string]any{"name": identity.Name, "location": identity.Location, "storageClass": "STANDARD",
		"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": true}, "publicAccessPrevention": "enforced"},
		"labels":           map[string]any{"ctrldb-operation": operationID}}
	if softDeleteSeconds > 0 {
		bucket.SoftDeletePolicy = &storage.BucketSoftDeletePolicy{RetentionDurationSeconds: softDeleteSeconds}
		document["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": strconv.FormatInt(softDeleteSeconds, 10)}
	}
	expect, err := json.Marshal(document)
	if err != nil {
		return nil, nil, errGoogleStorageSession
	}
	return bucket, expect, nil
}

// storageBucketPatch is `storage buckets update` with one setting, sent
// with the metageneration precondition when the CLI sent one.
func (r *googleIdentityReader) storageBucketPatch(ctx context.Context, target googleIdentityTarget, name string, patch *storage.Bucket, expect []byte, metageneration int64) error {
	path := "/storage/v1/b/" + name
	guard := &googleRunGuardHTTP{expect: expect, allowed: func(method, p string, q url.Values) bool {
		if method != http.MethodPatch || p != path {
			return false
		}
		if metageneration > 0 {
			return runPlainQuery(q, "ifMetagenerationMatch") && q.Get("ifMetagenerationMatch") == strconv.FormatInt(metageneration, 10)
		}
		return runPlainQuery(q)
	}}
	api, err := r.storageSessionAPI(ctx, target, guard)
	if err != nil {
		return err
	}
	defer r.closeIdle()
	call := api.Buckets.Patch(name, patch).Context(ctx)
	if metageneration > 0 {
		call = call.IfMetagenerationMatch(metageneration)
	}
	noteProviderMutation("storage")
	_, err = call.Do()
	return err
}

// storageBucketLock is `storage buckets update --lock-retention-period`.
func (r *googleIdentityReader) storageBucketLock(ctx context.Context, target googleIdentityTarget, name string, metageneration int64) error {
	path := "/storage/v1/b/" + name + "/lockRetentionPolicy"
	guard := &googleRunGuardHTTP{allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodPost && p == path && runPlainQuery(q, "ifMetagenerationMatch") && q.Get("ifMetagenerationMatch") == strconv.FormatInt(metageneration, 10)
	}}
	guard.noBody = true
	api, err := r.storageSessionAPI(ctx, target, guard)
	if err != nil {
		return err
	}
	defer r.closeIdle()
	noteProviderMutation("storage")
	_, err = api.Buckets.LockRetentionPolicy(name, metageneration).Context(ctx).Do()
	return err
}

// storageBucketPolicy reads the bucket's version 3 policy as the CLI's
// get-iam-policy did.
func (r *googleIdentityReader) storageBucketPolicy(ctx context.Context, target googleIdentityTarget, name string) ([]byte, error) {
	path := "/storage/v1/b/" + name + "/iam"
	guard := &googleRunGuardHTTP{allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodGet && p == path && runPlainQuery(q, "optionsRequestedPolicyVersion") && q.Get("optionsRequestedPolicyVersion") == "3"
	}}
	api, err := r.storageSessionAPI(ctx, target, guard)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err := api.Buckets.GetIamPolicy(name).OptionsRequestedPolicyVersion(3).Context(ctx).Do(); err != nil || guard.raw == nil {
		return nil, errGoogleStorageSession
	}
	return guard.raw, nil
}

// storageBucketChangeBinding is add/remove-iam-policy-binding: read the
// policy, change exactly one member of one role and condition, and write it
// back once with the read etag as version 3. Removing an absent binding
// fails, as the CLI's did.
func (r *googleIdentityReader) storageBucketChangeBinding(ctx context.Context, target googleIdentityTarget, name string, binding control.BucketBinding, add bool) error {
	current, err := r.storageBucketPolicy(ctx, target, name)
	if err != nil {
		return err
	}
	var policy map[string]any
	if json.Unmarshal(current, &policy) != nil {
		return errGoogleStorageSession
	}
	bindings, _ := policy["bindings"].([]any)
	changed, found := []any{}, false
	for _, value := range bindings {
		entry, _ := value.(map[string]any)
		if entry == nil {
			return errGoogleStorageSession
		}
		condition, _ := entry["condition"].(map[string]any)
		same := entry["role"] == binding.Role && condition != nil && condition["expression"] == binding.ConditionExpression &&
			condition["title"] == binding.ConditionTitle && (condition["description"] == nil || condition["description"] == "")
		if !same || found {
			changed = append(changed, entry)
			continue
		}
		found = true
		members, _ := entry["members"].([]any)
		kept, present := []any{}, false
		for _, member := range members {
			if member == binding.Member {
				present = true
				if !add {
					continue
				}
			}
			kept = append(kept, member)
		}
		if add && !present {
			kept = append(kept, binding.Member)
		}
		if !add && !present {
			return errGoogleStorageSession
		}
		if len(kept) > 0 {
			entry["members"] = kept
			changed = append(changed, entry)
		}
	}
	if !found {
		if !add {
			return errGoogleStorageSession
		}
		changed = append(changed, map[string]any{"role": binding.Role, "members": []any{binding.Member},
			"condition": map[string]any{"expression": binding.ConditionExpression, "title": binding.ConditionTitle}})
	}
	policy["bindings"], policy["version"] = changed, 3
	expect, err := json.Marshal(policy)
	if err != nil {
		return errGoogleStorageSession
	}
	var typed storage.Policy
	if json.Unmarshal(expect, &typed) != nil {
		return errGoogleStorageSession
	}
	path := "/storage/v1/b/" + name + "/iam"
	guard := &googleRunGuardHTTP{expect: expect, allowed: func(method, p string, q url.Values) bool {
		return method == http.MethodPut && p == path && runPlainQuery(q)
	}}
	api, err := r.storageSessionAPI(ctx, target, guard)
	if err != nil {
		return err
	}
	defer r.closeIdle()
	noteProviderMutation("storage")
	_, err = api.Buckets.SetIamPolicy(name, &typed).Context(ctx).Do()
	return err
}

// storageObjectNames lists live object names under prefix, as the CLI's
// leading-prefix filter over the bucket did.
func (r *googleIdentityReader) storageObjectNames(ctx context.Context, target googleIdentityTarget, bucket, prefix string, limit int) ([]string, error) {
	api, transport, err := r.storageInventoryClient(ctx, target, "/storage/v1/b/"+bucket+"/o")
	if err != nil {
		return nil, errGoogleStorageSession
	}
	defer r.closeIdle()
	names, tokens, token := []string{}, map[string]bool{}, ""
	for {
		call := api.Objects.List(bucket).Prefix(prefix).MaxResults(1000).Versions(false).SoftDeleted(false).Fields(wipeObjectNameFields)
		if token != "" {
			call = call.PageToken(token)
		}
		_, err := call.Context(ctx).Do()
		page, err := inventoryPage(transport, err)
		if err != nil || !onlyKeys(page, "items", "nextPageToken") {
			return nil, errGoogleStorageSession
		}
		items := []any{}
		if raw, present := page["items"]; present {
			var ok bool
			if items, ok = raw.([]any); !ok {
				return nil, errGoogleStorageSession
			}
		}
		for _, value := range items {
			object, ok := value.(map[string]any)
			name, isName := object["name"].(string)
			if !ok || len(object) != 1 || !isName || name == "" {
				return nil, errGoogleStorageSession
			}
			names = append(names, name)
		}
		if len(names) > limit {
			return nil, errGoogleStorageSession
		}
		next, isText := page["nextPageToken"].(string)
		if _, present := page["nextPageToken"]; present && (!isText || next == "") {
			return nil, errGoogleStorageSession
		}
		if next == "" {
			return names, nil
		}
		if len(next) > 4096 || tokens[next] {
			return nil, errGoogleStorageSession
		}
		tokens[next] = true
		token = next
	}
}

// storageSessionObjectWrite is `storage cp --if-generation-match=N`.
func (r *googleIdentityReader) storageSessionObjectWrite(ctx context.Context, target googleIdentityTarget, bucket, object string, content []byte, expected control.Generation) error {
	var checksum [4]byte
	binary.BigEndian.PutUint32(checksum[:], control.DescribeContent(content).CRC32C)
	_, err := r.insertObjectWrite(ctx, deploymentObjectWrite{Account: target.Account, Project: target.Project, Bucket: bucket, Object: object,
		ExpectedGeneration: uint64(expected), Content: bytes.Clone(content), CRC32C: base64.StdEncoding.EncodeToString(checksum[:])}, "storage")
	return err
}

// storageSessionMedia reads exactly one described generation.
func (r *googleIdentityReader) storageSessionMedia(ctx context.Context, target googleIdentityTarget, bucket, object string, generation control.Generation, timeout time.Duration) ([]byte, error) {
	var out bytes.Buffer
	media := googleObjectMediaTarget{Identity: target, Bucket: bucket, Object: object, Generation: int64(generation)}
	if r.objectMedia(ctx, media, &boundedWriter{w: &out, remaining: storageStdoutLimit}, timeout) != nil {
		return nil, errGoogleStorageSession
	}
	return out.Bytes(), nil
}

// googleCreateBucket is the session's bucket creation through the official
// client, in the legacy order: project-scoped discovery, durable intent,
// one insert, the original insert response as the durable receipt, the
// incarnation re-observed, then versioning for the audit bucket. The
// official client supplies the original insert descriptor directly, so no
// later same-name lookup stands in for it.
func (session *StorageSession) googleCreateBucket(ctx context.Context, operation storageOperation, identity control.BucketIdentity, versioning bool, original *control.BucketState) error {
	if _, exists, err := session.DescribeBucket(ctx, identity.Name); err != nil {
		return err
	} else if exists {
		return storageError(StorageFailurePrecondition, string(operation))
	}
	intentHash, err := session.recordBucketCreationIntent(identity)
	if err != nil {
		return err
	}
	softDelete := int64(0)
	if operation == opCreateControl {
		softDelete = controlSoftDeleteSeconds
	}
	bucket, expect, err := storageSessionBucketDocument(identity, session.authorization.OperationID, softDelete)
	if err != nil {
		return storageError(StorageFailureInvalid, string(operation))
	}
	// The insert's original response is kept even when the call fails after
	// the provider answered (cancellation or deadline): it is recorded as
	// the creation evidence, and nothing further runs.
	var raw []byte
	_, callErr := session.googleCall(ctx, operation, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		response, err := session.client.googleIdentity.storageBucketInsert(ctx, target, bucket, expect)
		raw = response
		return response, err
	})
	created, exists, err := googleBucketState(raw, identity.Name, session.projectNumber)
	if raw == nil || err != nil || !exists || session.bindProject(created).Identity != identity {
		if callErr != nil {
			_, _, _ = session.DescribeBucket(ctx, identity.Name)
			return callErr
		}
		return storageError(StorageFailureVerification, "original bucket creation response unavailable")
	}
	if err := session.recordBucketCreationReceipt(identity, created, raw, intentHash); err != nil {
		return err
	}
	if err := session.client.rememberCreatedBucket(session.bindProject(created)); err != nil {
		return err
	}
	if original != nil {
		*original = session.bindProject(created)
	}
	if callErr != nil {
		return callErr
	}
	observed, exists, err := session.DescribeBucket(ctx, identity.Name)
	if err != nil {
		return err
	}
	if !exists || observed.Identity != identity || observed.Generation != created.Generation || !observed.TimeCreated.Equal(created.TimeCreated) {
		return storageError(StorageFailureVerification, "created bucket incarnation changed")
	}
	if !versioning || session.preclaimAudit {
		return nil
	}
	return session.googleEnableVersioning(ctx, identity.Name)
}

// googleEnableVersioning is `storage buckets update --versioning`.
func (session *StorageSession) googleEnableVersioning(ctx context.Context, name string) error {
	_, err := session.googleCall(ctx, opEnableVersioning, func(ctx context.Context, target googleIdentityTarget) ([]byte, error) {
		return nil, session.client.googleIdentity.storageBucketPatch(ctx, target, name,
			&storage.Bucket{Versioning: &storage.BucketVersioning{Enabled: true}}, []byte(`{"versioning":{"enabled":true}}`), 0)
	})
	return err
}
