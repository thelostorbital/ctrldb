// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

var errGoogleStorageInventory = errors.New("storage inventory unavailable")

var (
	inventoryDecimal  = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	inventorySize     = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)
	growthObjectSize  = regexp.MustCompile(`^(0|[1-9][0-9]{0,18})$`)
	softDeleteSeconds = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
)

const (
	retentionMaxObjects = 10000
	growthMaxObjects    = 20000
	growthBucketFields  = "name,projectNumber,generation,metageneration,timeCreated"
	growthObjectFields  = "items(bucket,name,size,crc32c,generation,timeCreated),nextPageToken"
)

// inventoryText is Python's str() of a JSON string or number value.
func inventoryText(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	}
	return ""
}

func inventoryDecimalText(value any) bool {
	text, ok := value.(string)
	if !ok || !inventoryDecimal.MatchString(text) {
		return false
	}
	_, err := strconv.ParseUint(text, 10, 64)
	return err == nil
}

// storageInventoryClient confirms the identity and returns a storage client
// behind a GET-only guard for one path.
func (r *googleIdentityReader) storageInventoryClient(ctx context.Context, identity googleIdentityTarget, path string) (*storage.Service, *googleMonitoringReadHTTP, error) {
	transport := &googleMonitoringReadHTTP{base: r.base, host: "storage.googleapis.com", path: path}
	hc, logger, err := r.readGuardClient(ctx, identity, transport)
	if err != nil {
		return nil, nil, err
	}
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		r.closeIdle()
		return nil, nil, errGoogleStorageInventory
	}
	return api, transport, nil
}

func inventoryPage(transport *googleMonitoringReadHTTP, err error) (map[string]any, error) {
	var page map[string]any
	var apiErr *googleapi.Error
	if err != nil || errors.As(err, &apiErr) || transport.raw == nil || decodeVersionJSON(transport.raw, &page) != nil || page == nil {
		return nil, errGoogleStorageInventory
	}
	return page, nil
}

// growthStorage is disk_growth_storage.py under explicit ADC: the bucket
// identity before and after a bounded live listing of one prefix.
func (r *googleIdentityReader) growthStorage(ctx context.Context, t growthStorageTarget) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errGoogleStorageInventory }
	created, ok := statusNanos(t.CreatedAt)
	if !t.valid() || !ok {
		return fail()
	}
	identity := googleIdentityTarget{Account: t.Account, Project: t.Project}
	bucketAPI, bucketTransport, err := r.storageInventoryClient(ctx, identity, "/storage/v1/b/"+t.Bucket)
	if err != nil {
		return fail()
	}
	defer r.closeIdle()
	bucket := func() (map[string]any, error) {
		_, err := bucketAPI.Buckets.Get(t.Bucket).Fields(growthBucketFields).Context(ctx).Do()
		raw, err := inventoryPage(bucketTransport, err)
		if err != nil || len(raw) != 5 || raw["name"] != t.Bucket || raw["projectNumber"] != t.ProjectNumber || raw["generation"] != t.Generation || !inventoryDecimalText(raw["metageneration"]) {
			return nil, errGoogleStorageInventory
		}
		if at, ok := statusNanos(raw["timeCreated"]); !ok || at != created {
			return nil, errGoogleStorageInventory
		}
		return map[string]any{"name": raw["name"], "projectNumber": raw["projectNumber"], "generation": raw["generation"], "metageneration": raw["metageneration"], "createdAt": raw["timeCreated"]}, nil
	}
	before, err := bucket()
	if err != nil {
		return fail()
	}
	api, transport, err := r.storageInventoryClient(ctx, identity, "/storage/v1/b/"+t.Bucket+"/o")
	if err != nil {
		return fail()
	}
	objects, names, tokens, token := []map[string]any{}, map[string]bool{}, map[string]bool{}, ""
	complete := false
	for range growthMaxObjects + 1 {
		call := api.Objects.List(t.Bucket).Prefix(t.Prefix).MaxResults(1000).Versions(false).SoftDeleted(false).Fields(growthObjectFields)
		if token != "" {
			call = call.PageToken(token)
		}
		_, err := call.Context(ctx).Do()
		page, err := inventoryPage(transport, err)
		if err != nil || !onlyKeys(page, "items", "nextPageToken") {
			return fail()
		}
		items := []any{}
		if raw, present := page["items"]; present {
			if items, ok = raw.([]any); !ok {
				return fail()
			}
		}
		for _, value := range items {
			obj, ok := value.(map[string]any)
			if !ok || len(obj) != 6 || !onlyKeys(obj, "bucket", "name", "size", "crc32c", "generation", "timeCreated") || obj["bucket"] != t.Bucket || !inventoryDecimalText(obj["generation"]) {
				return fail()
			}
			name, isName := obj["name"].(string)
			if !isName || !restoreObjectPattern.MatchString(name) || len(name) > 1024 || !strings.HasPrefix(name, t.Prefix) || containsDotSegment(name) {
				return fail()
			}
			size, isSize := obj["size"].(string)
			if !isSize || !growthObjectSize.MatchString(size) {
				return fail()
			}
			if n, err := strconv.ParseUint(size, 10, 64); err != nil || n > 9223372036854775807 {
				return fail()
			}
			crcText, _ := obj["crc32c"].(string)
			crc, err := base64.StdEncoding.Strict().DecodeString(crcText)
			at, okAt := statusNanos(obj["timeCreated"])
			if err != nil || len(crc) != 4 || base64.StdEncoding.EncodeToString(crc) != crcText || !okAt || at < created {
				return fail()
			}
			if names[name] || len(objects) >= growthMaxObjects {
				return fail()
			}
			names[name] = true
			objects = append(objects, obj)
		}
		next, isText := page["nextPageToken"].(string)
		if _, present := page["nextPageToken"]; present && !isText {
			return fail()
		}
		if len(next) > 4096 || (next != "" && tokens[next]) {
			return fail()
		}
		if next == "" {
			complete = true
			break
		}
		tokens[next], token = true, next
	}
	if !complete {
		return fail()
	}
	after, err := bucket()
	first, _ := json.Marshal(before)
	second, _ := json.Marshal(after)
	if err != nil || string(first) != string(second) {
		return fail()
	}
	slices.SortStableFunc(objects, func(a, b map[string]any) int { return strings.Compare(a["name"].(string), b["name"].(string)) })
	result := map[string]any{"account": t.Account, "project": t.Project, "projectNumber": t.ProjectNumber, "bucket": t.Bucket, "generation": t.Generation, "createdAt": t.CreatedAt, "prefix": t.Prefix, "schema": "GrowthRecoveryStorageV1", "observedBucket": before, "objects": objects}
	return monitoringEncode(result)
}

// retentionBucketProjection is the program's bucket_projection.
func retentionBucketProjection(raw map[string]any, t retentionStorageTarget, created int64) (map[string]any, bool) {
	if raw["name"] != t.Bucket || inventoryText(raw["generation"]) != t.Generation || inventoryText(raw["projectNumber"]) != t.ProjectNumber {
		return nil, false
	}
	if at, ok := statusNanos(raw["timeCreated"]); !ok || at != created {
		return nil, false
	}
	location, isLocation := raw["location"].(string)
	if !inventoryDecimal.MatchString(inventoryText(raw["metageneration"])) || !isLocation {
		return nil, false
	}
	enabled := func(key string) bool {
		section, _ := raw[key].(map[string]any)
		on, _ := section["enabled"].(bool)
		return on
	}
	if enabled("hierarchicalNamespace") || enabled("autoclass") {
		return nil, false
	}
	soft := map[string]any{}
	if value, present := raw["softDeletePolicy"]; present {
		if soft, _ = value.(map[string]any); soft == nil || !onlyKeys(soft, "retentionDurationSeconds", "effectiveTime") {
			return nil, false
		}
	}
	duration := any("0")
	if value, present := soft["retentionDurationSeconds"]; present {
		duration = value
	}
	if text, ok := duration.(string); !ok || !softDeleteSeconds.MatchString(text) {
		return nil, false
	}
	retention := map[string]any{}
	if value, present := raw["retentionPolicy"]; present {
		if retention, _ = value.(map[string]any); retention == nil || !onlyKeys(retention, "retentionPeriod", "effectiveTime", "isLocked") {
			return nil, false
		}
	}
	if len(retention) > 0 {
		locked, present := retention["isLocked"]
		if _, isBool := locked.(bool); !inventoryDecimal.MatchString(inventoryText(retention["retentionPeriod"])) || (present && !isBool) {
			return nil, false
		}
		if _, ok := statusNanos(retention["effectiveTime"]); !ok {
			return nil, false
		}
	}
	versioning, _ := raw["versioning"].(map[string]any)
	objectRetention, _ := raw["objectRetention"].(map[string]any)
	versioned, _ := versioning["enabled"].(bool)
	return map[string]any{"name": raw["name"], "generation": inventoryText(raw["generation"]), "projectNumber": inventoryText(raw["projectNumber"]), "metageneration": inventoryText(raw["metageneration"]), "createdAt": raw["timeCreated"], "location": strings.ToLower(location), "storageClass": raw["storageClass"], "versioning": versioned, "softDeleteSeconds": duration, "retentionPolicy": retention, "objectRetentionEnabled": objectRetention["mode"] == "Enabled"}, true
}

// retentionObjectProjection is the program's object_projection.
func retentionObjectProjection(raw map[string]any, bucket string, soft bool) (map[string]any, bool) {
	name, isName := raw["name"].(string)
	if raw["bucket"] != bucket || !isName || len(name) == 0 || len(name) > 1024 {
		return nil, false
	}
	for _, field := range []string{"generation", "metageneration"} {
		if !inventoryDecimal.MatchString(inventoryText(raw[field])) {
			return nil, false
		}
	}
	size, isSize := raw["size"].(string)
	if !isSize || !inventorySize.MatchString(size) {
		return nil, false
	}
	if _, ok := statusNanos(raw["timeCreated"]); !ok {
		return nil, false
	}
	truthy := func(key string) bool {
		value, present := raw[key]
		text, isText := value.(string)
		return present && value != nil && (!isText || text != "") && value != false
	}
	for _, field := range []string{"timeDeleted", "softDeleteTime", "hardDeleteTime", "retentionExpirationTime"} {
		if truthy(field) {
			if _, ok := statusNanos(raw[field]); !ok {
				return nil, false
			}
		}
	}
	if soft != truthy("softDeleteTime") || soft != truthy("hardDeleteTime") {
		return nil, false
	}
	for _, field := range []string{"temporaryHold", "eventBasedHold"} {
		if value, present := raw[field]; present {
			if _, isBool := value.(bool); !isBool {
				return nil, false
			}
		}
	}
	retention := map[string]any{}
	if value, present := raw["retention"]; present {
		if retention, _ = value.(map[string]any); retention == nil || !onlyKeys(retention, "mode", "retainUntilTime") {
			return nil, false
		}
	}
	if len(retention) > 0 {
		if mode := retention["mode"]; mode != "Locked" && mode != "Unlocked" {
			return nil, false
		}
		if _, ok := statusNanos(retention["retainUntilTime"]); !ok {
			return nil, false
		}
	}
	result := map[string]any{}
	for _, key := range []string{"name", "size", "crc32c", "generation", "metageneration", "timeCreated", "storageClass", "timeDeleted", "softDeleteTime", "hardDeleteTime", "retentionExpirationTime"} {
		value, present := raw[key]
		if !present {
			value = ""
		}
		result[key] = value
	}
	hold := func(key string) any {
		if value, present := raw[key]; present {
			return value
		}
		return false
	}
	result["temporaryHold"], result["eventBasedHold"], result["retention"] = hold("temporaryHold"), hold("eventBasedHold"), retention
	return result, true
}

// retentionStorage is retention_storage.py under explicit ADC: the bucket
// before and after a bounded inventory of every generation (and, when soft
// deletion is enabled or required, every soft-deleted generation).
func (r *googleIdentityReader) retentionStorage(ctx context.Context, t retentionStorageTarget) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errGoogleStorageInventory }
	created, ok := statusNanos(t.CreatedAt)
	if !t.valid() || !ok {
		return fail()
	}
	identity := googleIdentityTarget{Account: t.Account, Project: t.Project}
	bucketAPI, bucketTransport, err := r.storageInventoryClient(ctx, identity, "/storage/v1/b/"+t.Bucket)
	if err != nil {
		return fail()
	}
	defer r.closeIdle()
	bucket := func() (map[string]any, error) {
		_, err := bucketAPI.Buckets.Get(t.Bucket).Context(ctx).Do()
		raw, err := inventoryPage(bucketTransport, err)
		if err != nil {
			return nil, err
		}
		projected, ok := retentionBucketProjection(raw, t, created)
		if !ok {
			return nil, errGoogleStorageInventory
		}
		return projected, nil
	}
	before, err := bucket()
	if err != nil {
		return fail()
	}
	api, transport, err := r.storageInventoryClient(ctx, identity, "/storage/v1/b/"+t.Bucket+"/o")
	if err != nil {
		return fail()
	}
	seconds, _ := strconv.ParseInt(before["softDeleteSeconds"].(string), 10, 64)
	softComplete := seconds > 0 || t.RequireSoftDeleted
	passes := []bool{false}
	if softComplete {
		passes = append(passes, true)
	}
	objects, identities := []map[string]any{}, map[string]bool{}
	for _, soft := range passes {
		token, seen, complete := "", map[string]bool{}, false
		for range 32 {
			call := api.Objects.List(t.Bucket).MaxResults(1000).Versions(!soft).SoftDeleted(soft)
			if token != "" {
				call = call.PageToken(token)
			}
			_, err := call.Context(ctx).Do()
			page, err := inventoryPage(transport, err)
			if err != nil || !onlyKeys(page, "kind", "items", "nextPageToken") {
				return fail()
			}
			items, _ := page["items"].([]any)
			if raw, present := page["items"]; present && items == nil && raw != nil {
				return fail()
			}
			for _, value := range items {
				item, isItem := value.(map[string]any)
				obj, ok := retentionObjectProjection(item, t.Bucket, soft)
				if !isItem || !ok {
					return fail()
				}
				key := obj["name"].(string) + "\x00" + inventoryText(obj["generation"])
				if identities[key] || len(objects) >= retentionMaxObjects {
					return fail()
				}
				identities[key] = true
				objects = append(objects, obj)
			}
			next, isText := page["nextPageToken"].(string)
			if raw, present := page["nextPageToken"]; present && raw != nil && !isText {
				return fail()
			}
			if next == "" {
				complete = true
				break
			}
			if len(next) > 4096 || seen[next] {
				return fail()
			}
			seen[next], token = true, next
		}
		if !complete {
			return fail()
		}
	}
	after, err := bucket()
	first, _ := json.Marshal(before)
	second, _ := json.Marshal(after)
	if err != nil || string(first) != string(second) {
		return fail()
	}
	slices.SortStableFunc(objects, func(a, b map[string]any) int {
		if c := strings.Compare(a["name"].(string), b["name"].(string)); c != 0 {
			return c
		}
		x, _ := strconv.ParseUint(inventoryText(a["generation"]), 10, 64)
		y, _ := strconv.ParseUint(inventoryText(b["generation"]), 10, 64)
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
		return 0
	})
	envelope := map[string]any{}
	if raw, err := json.Marshal(t); err != nil || json.Unmarshal(raw, &envelope) != nil {
		return fail()
	}
	envelope["schema"], envelope["observedBucket"], envelope["objects"], envelope["softDeletedComplete"] = "RetentionStorageV1", before, objects, softComplete
	return monitoringEncode(envelope)
}

// readGrowthStorageRaw and readRetentionStorageRaw choose the official client
// under explicit ADC and the legacy programs otherwise.
func (c *ReadClient) readGrowthStorageRaw(ctx context.Context, request runner.Request, runtime sdkRuntime, target growthStorageTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.googleIdentity.growthStorage(ctx, target)
	}
	result, err := c.boundary.runSDKGrowthStorage(ctx, request, runtime, target)
	if err != nil || result.Stderr.String() != "" {
		return nil, errGrowthAvailability
	}
	return result.Stdout, nil
}

func (c *ReadClient) readRetentionStorageRaw(ctx context.Context, request runner.Request, runtime sdkRuntime, target retentionStorageTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.googleIdentity.retentionStorage(ctx, target)
	}
	result, err := c.boundary.runSDKRetentionStorage(ctx, request, runtime, target)
	if err != nil || result.Stderr.String() != "" {
		return nil, errRetention
	}
	return result.Stdout, nil
}
