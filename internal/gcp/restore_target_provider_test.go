// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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
	sdk     string // the gcloud fixture's config (scripted project policy)
	project string
	home    *restoreReviewProvider
	bucket  string

	account string // the operator, the user of every compute operation
	// names resolves "collection/ID" references (the original network and
	// subnets) to names, as Compute Engine answers with name-based links.
	names map[string]string
	// images resolves a source image link to the image's numeric ID.
	images map[string]string

	mu      sync.Mutex
	created map[string]any            // the copy bucket while it exists
	objects map[string]map[string]any // copy bucket objects by name
	policy  map[string]any
	changes []string
	// compute holds the target's compute resources by path (by ID and by
	// name), and the operations they produced by path.
	compute    map[string]map[string]any
	operations map[string]map[string]any
	gone       map[string]bool           // deleted compute resource paths
	roles      map[string]map[string]any // the target's custom roles by path
	serial     map[string]string         // first-boot serial output by VM ID
	loginCA    []byte                    // OS Login's certificate authority key
	nextID     int
}

var restoreComputeInsert = regexp.MustCompile(`^/compute/v1/projects/([a-z0-9-]+)/(global|regions/[a-z0-9-]+|zones/[a-z0-9-]+)/(firewalls|addresses|disks|instances)$`)

// computeInsert creates one target compute resource from its submitted body
// and answers with the finished insert operation, as Compute Engine does.
func (p *restoreTargetProvider) computeInsert(r *http.Request, m []string) (int, any) {
	var body map[string]any
	if json.NewDecoder(r.Body).Decode(&body) != nil || m[1] != p.project {
		return 400, compositeGoogleError(400, "unexpected compute insertion")
	}
	name, _ := body["name"].(string)
	scope, collection := m[2], m[3]
	base := "https://www.googleapis.com/compute/v1/projects/" + p.project + "/" + scope
	if p.compute == nil {
		p.compute, p.operations = map[string]map[string]any{}, map[string]map[string]any{}
	}
	prefix := "/compute/v1/projects/" + p.project + "/" + scope + "/" + collection + "/"
	if name == "" || p.compute[prefix+name] != nil {
		return 409, compositeGoogleError(409, "already exists")
	}
	p.nextID++
	id := fmt.Sprint(7300000000000000000 + p.nextID)
	now := operationTime()
	body["kind"], body["id"], body["selfLink"], body["creationTimestamp"] = map[string]string{"firewalls": "compute#firewall", "addresses": "compute#address", "disks": "compute#disk", "instances": "compute#instance"}[collection], id, base+"/"+collection+"/"+name, now
	switch {
	case strings.HasPrefix(scope, "zones/"):
		body["zone"] = base
	case strings.HasPrefix(scope, "regions/"):
		body["region"] = base
	}
	p.resolveLinks(body)
	if image, ok := body["sourceImage"].(string); ok && body["sourceImageId"] == nil {
		// Compute Engine records the image's numeric ID; read the image as
		// the provider holds it.
		id, ok := p.images[image]
		if !ok {
			return 400, compositeGoogleError(400, "source image unavailable")
		}
		body["sourceImageId"] = id
	}
	if collection == "instances" {
		body["status"] = "RUNNING"
		// Compute Engine lists the VM as each attached disk's user.
		p.diskUsers(body, []any{body["selfLink"]})
	}
	if collection == "disks" {
		body["status"] = "READY"
	}
	p.compute[prefix+id], p.compute[prefix+name] = body, body
	if os.Getenv("CTRLDB_COMPOSITE_FAKE_LOG") != "" {
		raw, _ := json.Marshal(body)
		p.t.Logf("restore target: created %s %s", collection, raw)
	}
	op := p.computeOperation(scope, base, collection, name, id, "insert", r.URL.Query().Get("requestId"))
	p.changes = append(p.changes, "create "+collection+" "+name)
	return 200, op
}

// operationTime is a Compute Engine operation time: whole milliseconds, never
// before the request arrived. It returns once that moment has passed, so the
// caller's receipt time is after it, as network transit ensures live.
func operationTime() string {
	stamp := time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	time.Sleep(time.Until(stamp) + time.Millisecond)
	return stamp.Format(restoreTargetTime)
}

func (p *restoreTargetProvider) computeOperation(scope, base, collection, name, id, kind, request string) map[string]any {
	p.nextID++
	now := operationTime()
	opName := fmt.Sprintf("operation-restore-%d", p.nextID)
	op := map[string]any{"kind": "compute#operation", "id": fmt.Sprint(7400000000000000000 + p.nextID), "name": opName, "selfLink": base + "/operations/" + opName,
		"targetId": id, "targetLink": base + "/" + collection + "/" + name, "operationType": kind, "status": "DONE", "progress": 100,
		"user": p.account, "insertTime": now, "startTime": now, "endTime": now}
	if request != "" {
		op["clientOperationId"] = request
	}
	switch {
	case strings.HasPrefix(scope, "zones/"):
		op["zone"] = base
	case strings.HasPrefix(scope, "regions/"):
		op["region"] = base
	}
	p.operations["/compute/v1/projects/"+p.project+"/"+scope+"/operations/"+opName] = op
	return op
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
	case r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost && restoreComputeInsert.MatchString(path):
		return respond(p.computeInsert(r, restoreComputeInsert.FindStringSubmatch(path)))
	case r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodPost && strings.HasSuffix(path, "/setDeletionProtection") && p.compute[strings.TrimSuffix(path, "/setDeletionProtection")] != nil:
		resource := p.compute[strings.TrimSuffix(path, "/setDeletionProtection")]
		protect := r.URL.Query().Get("deletionProtection") != "false"
		resource["deletionProtection"] = protect
		collection := strings.TrimSuffix(path, "/setDeletionProtection")
		collection = collection[:strings.LastIndex(collection, "/")]
		scope := strings.TrimPrefix(collection[:strings.LastIndex(collection, "/")], "/compute/v1/projects/"+p.project+"/")
		p.changes = append(p.changes, fmt.Sprintf("protect instance %v %v", resource["name"], protect))
		return respond(200, p.computeOperation(scope, "https://www.googleapis.com/compute/v1/projects/"+p.project+"/"+scope, "instances", fmt.Sprint(resource["name"]), fmt.Sprint(resource["id"]), "setDeletionProtection", r.URL.Query().Get("requestId")))
	case r.URL.Host == "cloudresourcemanager.googleapis.com" && r.Method == http.MethodPost && path == "/v1/projects/"+p.project+":setIamPolicy":
		var request struct {
			Policy map[string]any `json:"policy"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.Policy == nil {
			return respond(400, compositeGoogleError(400, "unexpected policy write"))
		}
		policy, err := p.setProjectPolicy(request.Policy)
		if err != nil {
			return respond(409, compositeGoogleError(409, err.Error()))
		}
		return respond(200, policy)
	case r.URL.Host == "iam.googleapis.com" && r.Method == http.MethodPost && path == "/v1/projects/"+p.project+"/roles":
		var request struct {
			RoleID string         `json:"roleId"`
			Role   map[string]any `json:"role"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.RoleID == "" || request.Role == nil {
			return respond(400, compositeGoogleError(400, "unexpected role creation"))
		}
		name := "projects/" + p.project + "/roles/" + request.RoleID
		if p.roles == nil {
			p.roles = map[string]map[string]any{}
		}
		if p.roles["/v1/"+name] != nil {
			return respond(409, compositeGoogleError(409, "role exists"))
		}
		role := request.Role
		role["name"], role["etag"], role["deleted"] = name, "BwX0", false
		if role["stage"] == nil {
			role["stage"] = "GA"
		}
		p.roles["/v1/"+name] = role
		p.changes = append(p.changes, "create role "+request.RoleID)
		return respond(200, role)
	case r.URL.Host == "iam.googleapis.com" && p.roles[path] != nil:
		role := p.roles[path]
		switch r.Method {
		case http.MethodGet:
			return respond(200, role)
		case http.MethodDelete:
			if role["deleted"] == true {
				return respond(400, compositeGoogleError(400, "role already deleted"))
			}
			role["deleted"], role["etag"] = true, "BwX1"
			p.changes = append(p.changes, "delete role "+path)
			return respond(200, role)
		}
	case r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodGet && strings.HasSuffix(path, "/serialPort") && p.serial[path[strings.LastIndex(strings.TrimSuffix(path, "/serialPort"), "/")+1:len(path)-len("/serialPort")]] != "":
		contents := p.serial[path[strings.LastIndex(strings.TrimSuffix(path, "/serialPort"), "/")+1:len(path)-len("/serialPort")]]
		return respond(200, compositeProject(map[string]any{"kind": "compute#serialPortOutput", "contents": contents, "start": "0", "next": strconv.Itoa(len(contents))}, r.URL.Query().Get("fields")))
	case r.URL.Host == "oslogin.googleapis.com" && r.Method == http.MethodPost && strings.HasSuffix(path, ":signSshPublicKey"):
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return respond(400, compositeGoogleError(400, "certificate request"))
		}
		var request struct {
			SSHPublicKey    string `json:"sshPublicKey"`
			ServiceAccount  string `json:"serviceAccount"`
			ComputeInstance string `json:"computeInstance"`
		}
		if json.Unmarshal(raw, &request) != nil || !p.ownsInstance(request.ComputeInstance) {
			// Not the target VM: the deployment's own certificate fixture.
			r.Body = io.NopCloser(bytes.NewReader(raw))
			return nil, nil, false
		}
		certificate, err := p.signLogin(request.SSHPublicKey)
		if err != nil {
			return respond(400, compositeGoogleError(400, err.Error()))
		}
		p.changes = append(p.changes, "sign login certificate")
		return respond(200, map[string]string{"signedSshPublicKey": certificate})
	case r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodGet && p.operations[path] != nil:
		return respond(200, p.operations[path])
	case r.URL.Host == "compute.googleapis.com" && p.compute[path] != nil:
		resource := p.compute[path]
		switch r.Method {
		case http.MethodGet:
			return respond(200, compositeProject(resource, r.URL.Query().Get("fields")))
		case http.MethodDelete:
			id, name := fmt.Sprint(resource["id"]), fmt.Sprint(resource["name"])
			collection := path[:strings.LastIndex(path, "/")]
			scope := strings.TrimPrefix(collection[:strings.LastIndex(collection, "/")], "/compute/v1/projects/"+p.project+"/")
			base := "https://www.googleapis.com/compute/v1/projects/" + p.project + "/" + scope
			if strings.HasSuffix(collection, "/instances") {
				p.diskUsers(resource, nil)
			}
			delete(p.compute, collection+"/"+id)
			delete(p.compute, collection+"/"+name)
			if p.gone == nil {
				p.gone = map[string]bool{}
			}
			p.gone[collection+"/"+id], p.gone[collection+"/"+name] = true, true
			p.changes = append(p.changes, "delete "+collection[strings.LastIndex(collection, "/")+1:]+" "+name)
			return respond(200, p.computeOperation(scope, base, collection[strings.LastIndex(collection, "/")+1:], name, id, "delete", r.URL.Query().Get("requestId")))
		}
	case r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodGet && p.gone[path]:
		return respond(404, compositeGoogleError(404, "resource not found"))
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

// computeLink is a Compute Engine reference as the API answers it: a full
// URL naming the resource, for a request that named it by path or by ID.
func (p *restoreTargetProvider) computeLink(ref string) string {
	path := strings.TrimPrefix(ref, "https://www.googleapis.com/compute/v1/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return ref
	}
	last, collection := parts[len(parts)-1], parts[len(parts)-2]
	if name, ok := p.names[collection+"/"+last]; ok {
		parts[len(parts)-1] = name
	} else if resource := p.compute["/compute/v1/"+path]; resource != nil {
		parts[len(parts)-1] = fmt.Sprint(resource["name"])
	}
	return "https://www.googleapis.com/compute/v1/" + strings.Join(parts, "/")
}

// resolveLinks rewrites a created resource's network, subnetwork and disk
// references to the API's name-based form, and derives a disk's
// sourceImageId from an image named by ID.
func (p *restoreTargetProvider) resolveLinks(body map[string]any) {
	for _, key := range []string{"network", "subnetwork"} {
		if ref, ok := body[key].(string); ok {
			body[key] = p.computeLink(ref)
		}
	}
	if image, ok := body["sourceImage"].(string); ok {
		if id := image[strings.LastIndex(image, "/")+1:]; teardownDecimalID.MatchString(id) {
			body["sourceImageId"] = id
		}
	}
	if nics, ok := body["networkInterfaces"].([]any); ok {
		for _, nic := range nics {
			if n, ok := nic.(map[string]any); ok {
				p.resolveLinks(n)
			}
		}
	}
	if disks, ok := body["disks"].([]any); ok {
		for _, disk := range disks {
			if d, ok := disk.(map[string]any); ok {
				if ref, ok := d["source"].(string); ok {
					d["source"] = p.computeLink(ref)
				}
			}
		}
	}
}

// diskUsers sets the users of every disk the VM body attaches.
func (p *restoreTargetProvider) diskUsers(vm map[string]any, users []any) {
	disks, _ := vm["disks"].([]any)
	for _, disk := range disks {
		d, _ := disk.(map[string]any)
		source, _ := d["source"].(string)
		if resource := p.compute["/compute/v1/"+strings.TrimPrefix(source, "https://www.googleapis.com/compute/v1/")]; resource != nil {
			if users == nil {
				delete(resource, "users")
			} else {
				resource["users"] = users
			}
		}
	}
}

// setProjectPolicy replaces the project IAM policy the fixture publishes when
// the written etag is current, and returns it with a new etag.
func (p *restoreTargetProvider) setProjectPolicy(policy map[string]any) (map[string]any, error) {
	unlock, err := lockStorageFactoryState(p.state)
	if err != nil {
		return nil, err
	}
	defer unlock()
	key := filepath.Join(p.sdk, "responses", "projects_get-iam-policy_"+p.project)
	// The current policy is the one last served: a scripted sequence answers
	// "<key>.<count>", otherwise the plain key.
	served := key
	if count, err := os.ReadFile(key + ".count"); err == nil {
		served = key + "." + strings.TrimSpace(string(count))
	}
	raw, err := os.ReadFile(served)
	var current map[string]any
	if err != nil || json.Unmarshal(raw, &current) != nil {
		return nil, fmt.Errorf("project policy unavailable")
	}
	// The provider compares an etag's bytes: the product writes the URL-safe
	// base64 form of the standard-base64 etag it read (pz run b4c95f8d failed
	// on "K78dTO/91c0=" read and "K78dTO_91c0=" written).
	if !sameEtagBytes(current["etag"], policy["etag"]) {
		files, _ := filepath.Glob(key + "*")
		p.t.Logf("restore target: project policy etag %v (from %s) differs from the written %v; files %v", current["etag"], filepath.Base(served), policy["etag"], files)
		return nil, fmt.Errorf("concurrent policy change")
	}
	// The etag follows the policy's content, as a provider's version does.
	// Provider etags are canonical base64 of opaque bytes.
	content, _ := json.Marshal(map[string]any{"bindings": policy["bindings"], "version": policy["version"]})
	sum := sha256.Sum256(content)
	policy["etag"] = base64.StdEncoding.EncodeToString(sum[:8])
	written, err := json.Marshal(policy)
	if err != nil || os.WriteFile(key, written, 0600) != nil {
		return nil, fmt.Errorf("project policy write")
	}
	// The written policy replaces any scripted sequence for later reads.
	sequence, _ := filepath.Glob(key + ".*")
	for _, file := range sequence {
		suffix := strings.TrimPrefix(file, key+".")
		if suffix == "count" || strings.Trim(suffix, "0123456789") == "" {
			_ = os.Remove(file)
		}
	}
	// Every projection the fixture published keeps its own fields.
	projections, _ := filepath.Glob(key + ".*")
	for _, projected := range projections {
		var fields map[string]any
		raw, err := os.ReadFile(projected)
		if err != nil || json.Unmarshal(raw, &fields) != nil {
			continue // sequence counters and other non-policy files
		}
		for field := range fields {
			fields[field] = policy[field]
		}
		view, _ := json.Marshal(fields)
		if os.WriteFile(projected, view, 0600) != nil {
			return nil, fmt.Errorf("project policy write")
		}
	}
	p.changes = append(p.changes, "set project policy")
	return policy, nil
}

// publishSerial sets a target VM's first-boot serial output.
func (p *restoreTargetProvider) publishSerial(id, contents string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.serial == nil {
		p.serial = map[string]string{}
	}
	p.serial[id] = contents
}

// ownsInstance reports whether an OS Login compute instance reference
// ("projects/P/zones/Z/instances/ID") names a target VM of this provider.
func (p *restoreTargetProvider) ownsInstance(ref string) bool {
	id := ref[strings.LastIndex(ref, "/")+1:]
	for path, resource := range p.compute {
		if strings.Contains(path, "/instances/") && fmt.Sprint(resource["id"]) == id {
			return true
		}
	}
	return false
}

// signLogin issues a short OS Login user certificate for the operator, as the
// deployment's own certificate fixture does.
func (p *restoreTargetProvider) signLogin(public string) (string, error) {
	ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(p.loginCA))
	if err != nil {
		return "", err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: "synthetic-oslogin", ValidPrincipals: []string{"operator_example_invalid"}, ValidAfter: uint64(now.Add(-time.Second).Unix()), ValidBefore: uint64(now.Add(4 * time.Minute).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return "", err
	}
	return string(ssh.MarshalAuthorizedKey(cert)), nil
}

// sameEtagBytes reports whether two etags, each in standard or URL-safe
// base64, carry the same bytes.
func sameEtagBytes(a, b any) bool {
	decode := func(v any) ([]byte, bool) {
		text, ok := v.(string)
		if !ok || text == "" {
			return nil, false
		}
		if raw, err := base64.StdEncoding.DecodeString(text); err == nil {
			return raw, true
		}
		raw, err := base64.URLEncoding.DecodeString(text)
		return raw, err == nil
	}
	x, okA := decode(a)
	y, okB := decode(b)
	return okA && okB && bytes.Equal(x, y)
}
