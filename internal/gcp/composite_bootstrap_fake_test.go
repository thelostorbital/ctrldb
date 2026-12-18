// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
)

// bootstrapRoute serves the pinned first-boot executable's create-only upload,
// its metadata read and the operator's storage.objects.create probe for it.
// Objects are content-addressed and kept in memory; no fixture program or
// other provider state is involved.
func (f *compositeGoogleFake) bootstrapRoute(r *http.Request) (int, any, bool) {
	switch {
	case r.URL.Host == "policytroubleshooter.googleapis.com" && r.Method == http.MethodPost:
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var input struct {
			AccessTuple struct {
				Principal, FullResourceName, Permission string
				ConditionContext                        *struct {
					Resource struct{ Name, Service, Type string } `json:"resource"`
				} `json:"conditionContext"`
			} `json:"accessTuple"`
		}
		tuple := &input.AccessTuple
		if json.Unmarshal(raw, &input) != nil || tuple.Permission != "storage.objects.create" || tuple.ConditionContext == nil || !strings.Contains(tuple.ConditionContext.Resource.Name, "/objects/bootstrap/") {
			return 0, nil, false
		}
		// The bucket is the resource; the real API refuses an object name.
		if strings.Contains(tuple.FullResourceName, "/objects/") || tuple.ConditionContext.Resource.Type != "storage.googleapis.com/Object" {
			return 400, compositeGoogleError(400, "fullResourceName is not a valid name"), true
		}
		c := tuple.ConditionContext.Resource
		granted := map[string]any{
			"accessTuple": map[string]any{"principal": tuple.Principal, "fullResourceName": tuple.FullResourceName, "permission": tuple.Permission,
				"conditionContext": map[string]any{"resource": map[string]any{"name": c.Name, "service": c.Service, "type": c.Type}}},
			"overallAccessState":     "CAN_ACCESS",
			"allowPolicyExplanation": map[string]any{"allowAccessState": "ALLOW_ACCESS_STATE_GRANTED"},
			"denyPolicyExplanation":  map[string]any{"denyAccessState": "DENY_ACCESS_STATE_NOT_DENIED"},
			"pabPolicyExplanation":   map[string]any{"principalAccessBoundaryAccessState": "PAB_ACCESS_STATE_NOT_ENFORCED"},
		}
		return 200, compositeProject(granted, r.URL.Query().Get("fields")), true
	case r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/storage/v1/b/"):
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "multipart/related" {
			return 0, nil, false
		}
		reader := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
		var metadata struct{ Name, ContentType string }
		var content []byte
		for i := 0; i < 2; i++ {
			part, err := reader.NextPart()
			if err != nil {
				return 0, nil, false
			}
			data, _ := io.ReadAll(part)
			if i == 0 && json.Unmarshal(data, &metadata) != nil {
				return 0, nil, false
			}
			content = data
		}
		if !strings.HasPrefix(metadata.Name, "bootstrap/") {
			return 0, nil, false
		}
		bucket := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/upload/storage/v1/b/"), "/o")
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls["POST storage.googleapis.com/upload/storage/v1/b/{bucket}/o#bootstrap"]++
		if f.bootstrap == nil {
			f.bootstrap = map[string]bootstrapObjectObservation{}
		}
		if _, exists := f.bootstrap[bucket+"/"+metadata.Name]; exists || r.URL.Query().Get("ifGenerationMatch") != "0" {
			return 412, compositeGoogleError(412, "conditionNotMet"), true
		}
		var crc [4]byte
		binary.BigEndian.PutUint32(crc[:], crc32.Checksum(content, crc32.MakeTable(crc32.Castagnoli)))
		sum := md5.Sum(content)
		o := bootstrapObjectObservation{Bucket: bucket, Name: metadata.Name, Generation: strconv.Itoa(1700000000000000 + len(f.bootstrap) + 1), Size: strconv.Itoa(len(content)),
			CRC32C: base64.StdEncoding.EncodeToString(crc[:]), MD5Hash: base64.StdEncoding.EncodeToString(sum[:]), ContentType: metadata.ContentType}
		f.bootstrap[bucket+"/"+metadata.Name] = o
		return 200, o, true
	case r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/o/bootstrap/"):
		bucket, name, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/storage/v1/b/"), "/o/")
		if !ok {
			return 0, nil, false
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		o, exists := f.bootstrap[bucket+"/"+name]
		if !exists {
			return 404, compositeGoogleError(404, "No such object"), true
		}
		return 200, o, true
	}
	return 0, nil, false
}
