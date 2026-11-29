// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
)

const bucketNameInventoryFields = "items(name,generation,projectNumber),nextPageToken,unreachable"

// bucketNameInventory is bucket_name_inventory.py under explicit ADC: every
// page of the live and soft-deleted project bucket listings under the name
// prefix must succeed (no partial success, no unreachable locations), and only
// incarnations with exactly the name are reported.
func (r *googleIdentityReader) bucketNameInventory(ctx context.Context, t bucketNameInventoryTarget) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errGoogleStorageInventory }
	if !t.valid() {
		return fail()
	}
	api, transport, err := r.storageInventoryClient(ctx, googleIdentityTarget{Account: t.Account, Project: t.Project, ProjectNumber: t.ProjectNumber}, "/storage/v1/b")
	if err != nil {
		return fail()
	}
	defer r.closeIdle()
	result := map[string]any{"schema": "BucketNameInventoryV1", "account": t.Account, "project": t.Project, "projectNumber": t.ProjectNumber, "name": t.Name, "live": []any{}, "softDeleted": []any{}}
	positive := func(value any) (string, bool) {
		text := inventoryText(value)
		n, err := strconv.ParseUint(text, 10, 64)
		return text, err == nil && n > 0 && strconv.FormatUint(n, 10) == text
	}
	for _, pass := range []struct {
		deleted bool
		key     string
	}{{false, "live"}, {true, "softDeleted"}} {
		token, tokens, identities, complete := "", map[string]bool{}, map[string]bool{}, false
		matches := []any{}
		for range 100 {
			call := api.Buckets.List(t.Project).Prefix(t.Name).SoftDeleted(pass.deleted).ReturnPartialSuccess(false).MaxResults(100).Fields(googleapi.Field(bucketNameInventoryFields))
			if token != "" {
				call = call.PageToken(token)
			}
			_, err := call.Context(ctx).Do()
			page, err := inventoryPage(transport, err)
			if err != nil || !onlyKeys(page, "items", "nextPageToken", "unreachable") {
				return fail()
			}
			if unreachable, present := page["unreachable"]; present {
				if list, ok := unreachable.([]any); !ok || len(list) != 0 {
					return fail()
				}
			}
			items, _ := page["items"].([]any)
			for _, value := range items {
				item, ok := value.(map[string]any)
				if !ok || len(item) != 3 || !onlyKeys(item, "name", "generation", "projectNumber") {
					return fail()
				}
				name, _ := item["name"].(string)
				generation, okGeneration := positive(item["generation"])
				number, okNumber := positive(item["projectNumber"])
				if !strings.HasPrefix(name, t.Name) || !okGeneration || !okNumber || number != t.ProjectNumber || identities[name+"\x00"+generation] {
					return fail()
				}
				identities[name+"\x00"+generation] = true
				if name == t.Name {
					matches = append(matches, map[string]any{"name": name, "generation": generation, "projectNumber": number})
				}
			}
			next, isText := page["nextPageToken"].(string)
			if raw, present := page["nextPageToken"]; present && raw != nil && !isText {
				return fail()
			}
			if next == "" {
				complete = true
				break
			}
			if len(next) > 4096 || tokens[next] {
				return fail()
			}
			tokens[next], token = true, next
		}
		if !complete {
			return fail()
		}
		result[pass.key] = matches
	}
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > 65536 {
		return fail()
	}
	return raw, nil
}

// readBucketNameInventory chooses the official client under explicit ADC and
// the legacy program otherwise.
func (c *ReadClient) readBucketNameInventory(ctx context.Context, request runner.Request, runtime sdkRuntime, target bucketNameInventoryTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.googleIdentity.bucketNameInventory(ctx, target)
	}
	result, err := c.boundary.runSDKBucketNameInventory(ctx, request, runtime, target)
	if err != nil || result.Stderr.String() != "" {
		return nil, errGoogleStorageInventory
	}
	return result.Stdout, nil
}
