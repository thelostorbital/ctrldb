// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

const (
	restoreMaxObjects      = 20000
	restoreMaxRead         = 1 << 20
	restoreMaxTableList    = 4 << 20 // a backup's metadata.json: about 540 bytes a collection
	restoreMaxRewriteCalls = 64
)

var restoreLegacyRoles = []string{"roles/storage.legacyBucketOwner", "roles/storage.legacyBucketReader", "roles/storage.legacyObjectOwner", "roles/storage.legacyObjectReader"}

// restoreSummary is the program's object summary: checksum, size and an
// exact positive generation are required; numbers become decimal strings.
func restoreSummary(item map[string]any) (map[string]any, bool) {
	crc, _ := item["crc32c"].(string)
	size, sized := restoreSummaryText(item["size"])
	generation, _ := restoreSummaryText(item["generation"])
	bucket, okBucket := item["bucket"]
	name, okName := item["name"]
	created, okCreated := item["timeCreated"]
	if crc == "" || !sized || !restoreGenerationPattern.MatchString(generation) || !okBucket || !okName || !okCreated {
		return nil, false
	}
	return map[string]any{"bucket": bucket, "name": name, "size": size, "crc32c": crc, "generation": generation, "timeCreated": created}, true
}

// restoreStorage dispatches one closed target through storage/v1 and returns
// its RestoreStorageV1 reply.
func (r *googleIdentityReader) restoreStorage(ctx context.Context, t restoreStorageTarget) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errRestoreStorage }
	if !t.valid() {
		return fail()
	}
	identity := googleIdentityTarget{Account: t.Account, Project: t.Project}
	result := map[string]any{}
	if raw, err := json.Marshal(t); err != nil || json.Unmarshal(raw, &result) != nil {
		return fail()
	}
	result["schema"] = "RestoreStorageV1"
	read := func(path string, decoded bool, call func(*storage.Service, *googleMonitoringReadHTTP) error) error {
		transport := &googleMonitoringReadHTTP{base: r.base, host: "storage.googleapis.com", path: path, decoded: decoded}
		hc, logger, err := r.readGuardClient(ctx, identity, transport)
		if err != nil {
			return err
		}
		defer r.closeIdle()
		hc.Timeout = time.Minute
		api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
		if err != nil {
			return errRestoreStorage
		}
		return call(api, transport)
	}
	write := func(method, path string, decoded bool, call func(*storage.Service) error) ([]byte, error) {
		transport := &googleSingleDispatchHTTP{base: r.base, method: method, host: "storage.googleapis.com", path: path, mutation: "restore", decoded: decoded}
		return r.singleDispatchGuarded(ctx, identity, transport, "RestoreStorageFailureV1", func(hc *http.Client, logger *slog.Logger) error {
			hc.Timeout = time.Minute
			api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			return call(api)
		})
	}
	switch t.Kind {
	case "bucket":
		labels := map[string]string{}
		for k, v := range t.Labels {
			labels[k] = v
		}
		bucket := &storage.Bucket{Name: t.Bucket, Location: strings.ToUpper(t.Location), StorageClass: "STANDARD", Labels: labels,
			IamConfiguration: &storage.BucketIamConfiguration{UniformBucketLevelAccess: &storage.BucketIamConfigurationUniformBucketLevelAccess{Enabled: true}, PublicAccessPrevention: "enforced"},
			SoftDeletePolicy: &storage.BucketSoftDeletePolicy{RetentionDurationSeconds: 0, ForceSendFields: []string{"RetentionDurationSeconds"}}}
		raw, err := write(http.MethodPost, "/storage/v1/b", false, func(api *storage.Service) error {
			_, err := api.Buckets.Insert(t.Project, bucket).Context(ctx).Do()
			return err
		})
		var created map[string]any
		if err != nil || monitoringJSON(raw, &created) != nil || created["name"] != t.Bucket {
			return raw, errRestoreStorage
		}
		if generation, _ := restoreSummaryText(created["generation"]); !restoreGenerationPattern.MatchString(generation) {
			return raw, errRestoreStorage
		}
		result["created"] = created
	case "grant":
		var current storage.Policy
		err := read("/storage/v1/b/"+t.Bucket+"/iam", false, func(api *storage.Service, transport *googleMonitoringReadHTTP) error {
			if _, err := api.Buckets.GetIamPolicy(t.Bucket).OptionsRequestedPolicyVersion(3).Context(ctx).Do(); err != nil || transport.raw == nil {
				return errRestoreStorage
			}
			return json.Unmarshal(transport.raw, &current)
		})
		if err != nil || current.Etag == "" {
			return fail()
		}
		for _, b := range current.Bindings {
			if b == nil || !slices.Contains(restoreLegacyRoles, b.Role) || b.Condition != nil {
				return fail()
			}
		}
		wanted := &storage.Policy{Bindings: append(slices.Clone(current.Bindings), &storage.PolicyBindings{Role: "roles/storage.objectAdmin", Members: []string{t.Member}}), Etag: current.Etag, Version: 3}
		raw, err := write(http.MethodPut, "/storage/v1/b/"+t.Bucket+"/iam", false, func(api *storage.Service) error {
			_, err := api.Buckets.SetIamPolicy(t.Bucket, wanted).Context(ctx).Do()
			return err
		})
		var policy map[string]any
		if err != nil || monitoringJSON(raw, &policy) != nil {
			return raw, errRestoreStorage
		}
		result["policy"] = policy
	case "objects":
		objects := []map[string]any{}
		err := read("/storage/v1/b/"+t.Bucket+"/o", false, func(api *storage.Service, transport *googleMonitoringReadHTTP) error {
			token, seen := "", map[string]bool{}
			for {
				call := api.Objects.List(t.Bucket).Prefix(t.Prefix).MaxResults(1000)
				if token != "" {
					call = call.PageToken(token)
				}
				var page struct {
					Items         []map[string]any `json:"items"`
					NextPageToken string           `json:"nextPageToken"`
				}
				if _, err := call.Context(ctx).Do(); err != nil || transport.raw == nil || monitoringJSON(transport.raw, &page) != nil {
					return errRestoreStorage
				}
				for _, item := range page.Items {
					name, _ := item["name"].(string)
					summary, ok := restoreSummary(item)
					if item["bucket"] != t.Bucket || !strings.HasPrefix(name, t.Prefix) || !ok {
						return errRestoreStorage
					}
					objects = append(objects, summary)
					if len(objects) > restoreMaxObjects {
						return errRestoreStorage
					}
				}
				if page.NextPageToken == "" {
					return nil
				}
				if seen[page.NextPageToken] || ctx.Err() != nil {
					return errRestoreStorage
				}
				seen[page.NextPageToken], token = true, page.NextPageToken
			}
		})
		if err != nil {
			return fail()
		}
		slices.SortStableFunc(objects, func(a, b map[string]any) int { return strings.Compare(a["name"].(string), b["name"].(string)) })
		result["objects"] = objects
	case "object":
		generation, _ := strconv.ParseInt(t.Generation, 10, 64)
		var meta map[string]any
		var data []byte
		err := read("/storage/v1/b/"+t.Bucket+"/o/"+t.Name, true, func(api *storage.Service, transport *googleMonitoringReadHTTP) error {
			if _, err := api.Objects.Get(t.Bucket, t.Name).Generation(generation).Context(ctx).Do(); err != nil || transport.raw == nil {
				return errRestoreStorage
			}
			var item map[string]any
			var ok bool
			if monitoringJSON(transport.raw, &item) != nil {
				return errRestoreStorage
			}
			if meta, ok = restoreSummary(item); !ok || meta["name"] != t.Name || meta["generation"] != t.Generation {
				return errRestoreStorage
			}
			size, err := strconv.ParseInt(meta["size"].(string), 10, 64)
			limit := int64(restoreMaxRead)
			if strings.HasSuffix(t.Name, "/metadata.json") {
				limit = restoreMaxTableList
			}
			if err != nil || size > limit {
				return errRestoreStorage
			}
			res, err := api.Objects.Get(t.Bucket, t.Name).Generation(generation).Context(ctx).Download()
			if err != nil {
				return errRestoreStorage
			}
			defer func() { _ = res.Body.Close() }()
			data, err = io.ReadAll(io.LimitReader(res.Body, limit+1))
			if err != nil || int64(len(data)) != size {
				return errRestoreStorage
			}
			return nil
		})
		if err != nil {
			return fail()
		}
		result["object"], result["content"] = meta, base64.StdEncoding.EncodeToString(data)
	case "copy":
		generation, _ := strconv.ParseInt(t.Generation, 10, 64)
		path := "/storage/v1/b/" + t.Bucket + "/o/" + t.Name + "/rewriteTo/b/" + t.Destination + "/o/" + t.Name
		token := ""
		var reply map[string]any
		for calls := 1; ; calls++ {
			if calls > restoreMaxRewriteCalls {
				return fail()
			}
			// ifGenerationMatch=0 creates only: an existing object stops the copy.
			raw, err := write(http.MethodPost, path, true, func(api *storage.Service) error {
				call := api.Objects.Rewrite(t.Bucket, t.Name, t.Destination, t.Name, &storage.Object{}).SourceGeneration(generation).IfGenerationMatch(0)
				if token != "" {
					call = call.RewriteToken(token)
				}
				_, err := call.Context(ctx).Do()
				return err
			})
			if err != nil || monitoringJSON(raw, &reply) != nil {
				return raw, errRestoreStorage
			}
			if reply["done"] == true {
				break
			}
			if token, _ = reply["rewriteToken"].(string); token == "" {
				return raw, errRestoreStorage
			}
		}
		resource, _ := reply["resource"].(map[string]any)
		copied, ok := restoreSummary(resource)
		if !ok || copied["bucket"] != t.Destination || copied["name"] != t.Name {
			return fail()
		}
		result["copy"] = copied
	default:
		return fail()
	}
	return monitoringEncode(result)
}

func restoreSummaryText(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	}
	return "", false
}
