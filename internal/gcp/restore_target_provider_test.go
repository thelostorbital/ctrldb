// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// restoreTargetTime is Cloud Storage's timestamp form (milliseconds).
const restoreTargetTime = "2006-01-02T15:04:05.000Z07:00"

// restoreTargetProvider models the isolated restore target's own resources in
// front of the completed-apply composite: the copy bucket with its objects and
// IAM policy, and deletion of the target's host identity. Every other request
// goes to next. It records each change so a test can check cleanup.
type restoreTargetProvider struct {
	t       *testing.T
	next    http.RoundTripper
	state   string // composite provider state file (identities)
	project string
	home    *restoreReviewProvider
	bucket  string

	mu      sync.Mutex
	created map[string]any            // the copy bucket while it exists
	objects map[string]map[string]any // copy bucket objects by name
	policy  map[string]any
	changes []string
}

func (p *restoreTargetProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err, served := p.serve(r)
	if !served {
		return p.next.RoundTrip(r)
	}
	if os.Getenv("CTRLDB_COMPOSITE_FAKE_LOG") != "" && response != nil {
		p.t.Logf("restore target: %s %s%s?%s -> %d", r.Method, r.URL.Host, r.URL.Path, r.URL.RawQuery, response.StatusCode)
	}
	return response, err
}

// serve answers a request for the target's own resources; served is false
// for every other request.
func (p *restoreTargetProvider) serve(r *http.Request) (_ *http.Response, _ error, served bool) {
	served = true
	respond := func(status int, body any) (*http.Response, error, bool) {
		if status == http.StatusNoContent {
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil, true
		}
		response := compositeJSON(status, body)
		response.Request = r
		return response, nil, true
	}
	path := r.URL.Path
	bucketPath := "/storage/v1/b/" + p.bucket
	homeObjects := "/storage/v1/b/" + p.home.bucket + "/o/"
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodPost && path == "/storage/v1/b":
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["name"] != p.bucket || r.URL.Query().Get("project") != p.project || p.created != nil {
			return respond(400, compositeGoogleError(400, "unexpected bucket creation"))
		}
		now := time.Now().UTC().Format(restoreTargetTime)
		body["kind"], body["id"], body["projectNumber"], body["generation"], body["metageneration"] = "storage#bucket", p.bucket, "123456789", "1800000000000001", "1"
		body["timeCreated"], body["updated"], body["locationType"] = now, now, "region"
		p.created, p.objects = body, map[string]map[string]any{}
		p.policy = map[string]any{"kind": "storage#policy", "resourceId": "projects/_/buckets/" + p.bucket, "version": 1, "etag": "CAE=", "bindings": []any{map[string]any{"role": "roles/storage.legacyBucketOwner", "members": []any{"projectOwner:" + p.project}}}}
		p.changes = append(p.changes, "create bucket")
		return respond(200, body)
	case r.URL.Host == "storage.googleapis.com" && path == bucketPath:
		if p.created == nil {
			return respond(404, compositeGoogleError(404, "bucket not found"))
		}
		switch r.Method {
		case http.MethodGet:
			return respond(200, compositeProject(p.created, r.URL.Query().Get("fields")))
		case http.MethodDelete:
			if len(p.objects) != 0 || r.URL.Query().Get("ifMetagenerationMatch") != fmt.Sprint(p.created["metageneration"]) {
				return respond(412, compositeGoogleError(412, "bucket not empty or changed"))
			}
			p.created, p.changes = nil, append(p.changes, "delete bucket")
			return respond(http.StatusNoContent, nil)
		}
	case r.URL.Host == "storage.googleapis.com" && path == bucketPath+"/iam" && p.created != nil:
		switch r.Method {
		case http.MethodGet:
			return respond(200, p.policy)
		case http.MethodPut:
			var policy map[string]any
			if json.NewDecoder(r.Body).Decode(&policy) != nil || policy["etag"] != p.policy["etag"] {
				return respond(412, compositeGoogleError(412, "policy changed"))
			}
			policy["kind"], policy["resourceId"], policy["etag"] = "storage#policy", "projects/_/buckets/"+p.bucket, "CAI="
			p.policy, p.changes = policy, append(p.changes, "grant bucket")
			return respond(200, policy)
		}
	case r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && path == bucketPath+"/o" && p.created != nil:
		names := make([]string, 0, len(p.objects))
		for name := range p.objects {
			if strings.HasPrefix(name, r.URL.Query().Get("prefix")) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		items := []any{}
		for _, name := range names {
			items = append(items, p.objects[name])
		}
		return respond(200, map[string]any{"kind": "storage#objects", "items": items})
	case r.URL.Host == "storage.googleapis.com" && strings.HasPrefix(path, bucketPath+"/o/") && p.created != nil:
		name := strings.TrimPrefix(path, bucketPath+"/o/")
		object, ok := p.objects[name]
		if !ok || (r.URL.Query().Has("generation") && r.URL.Query().Get("generation") != object["generation"]) {
			return respond(404, compositeGoogleError(404, "object not found"))
		}
		switch r.Method {
		case http.MethodGet:
			return respond(200, compositeProject(object, r.URL.Query().Get("fields")))
		case http.MethodDelete:
			delete(p.objects, name)
			p.changes = append(p.changes, "delete object "+name)
			return respond(http.StatusNoContent, nil)
		}
	case r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodPost && strings.HasPrefix(path, homeObjects) && strings.Contains(path, "/rewriteTo/b/"+p.bucket+"/o/"):
		source, destination, _ := strings.Cut(strings.TrimPrefix(path, homeObjects), "/rewriteTo/b/"+p.bucket+"/o/")
		q := r.URL.Query()
		if p.created == nil || source != destination || q.Get("ifGenerationMatch") != "0" || p.objects[destination] != nil {
			return respond(412, compositeGoogleError(412, "copy precondition"))
		}
		for _, o := range p.home.objects {
			if o.Name != source || o.Generation != q.Get("sourceGeneration") {
				continue
			}
			copied := map[string]any{"kind": "storage#object", "bucket": p.bucket, "name": o.Name, "size": o.Size, "crc32c": o.CRC32C, "generation": fmt.Sprint(1800000000100000 + len(p.objects)), "metageneration": "1", "storageClass": "STANDARD", "timeCreated": time.Now().UTC().Format(restoreTargetTime)}
			p.objects[destination] = copied
			p.changes = append(p.changes, "copy "+o.Name)
			return respond(200, map[string]any{"kind": "storage#rewriteResponse", "done": true, "totalBytesRewritten": o.Size, "objectSize": o.Size, "resource": copied})
		}
		return respond(404, compositeGoogleError(404, "no such source generation"))
	case r.URL.Host == "iam.googleapis.com" && r.Method == http.MethodDelete && strings.HasPrefix(path, "/v1/projects/-/serviceAccounts/"):
		if err := p.deleteIdentity(strings.TrimPrefix(path, "/v1/projects/-/serviceAccounts/")); err != nil {
			return respond(404, compositeGoogleError(404, err.Error()))
		}
		p.changes = append(p.changes, "delete identity")
		return respond(200, map[string]any{})
	}
	return nil, nil, false
}

// deleteIdentity removes the restore target's identity (never the original
// deployment's) from the composite provider state.
func (p *restoreTargetProvider) deleteIdentity(escaped string) error {
	id, err := url.PathUnescape(escaped)
	if err != nil {
		return err
	}
	unlock, err := lockStorageFactoryState(p.state)
	if err != nil {
		return err
	}
	defer unlock()
	state, err := readStorageFactoryState(p.state)
	if err != nil {
		return err
	}
	identity, ok := state.Identities["restore-host-identity"]
	if !ok || (identity.UniqueID != id && identity.Email != id) {
		return fmt.Errorf("not the restore target identity")
	}
	delete(state.Identities, "restore-host-identity")
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return os.WriteFile(p.state, raw, 0600)
}
