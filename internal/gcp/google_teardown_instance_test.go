// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const teardownInstanceFixture = `{"id":"9007199254740993","name":"example-vm","creationTimestamp":"2026-10-07T00:00:00Z","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a","deletionProtection":false,"disks":[{"source":"https://www.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a/disks/example-disk","autoDelete":false}],"status":"FUTURE","futureField":"fictional"}`

func teardownInstanceTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "compute-instance", Scope: "asia-south1-a", Name: "9007199254740993"}
}

func teardownInstanceReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/zones/asia-south1-a/instances/9007199254740993" || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownInstanceFullFreshObservation(t *testing.T) {
	r, calls := teardownInstanceReaderFixture(t, teardownInstanceFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownInstanceTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["id"] != "9007199254740993" || resource["futureField"] != "fictional" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownInstanceOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownInstanceReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownInstance(context.Background(), teardownInstanceTarget())
		if status == 404 {
			if err != nil || got.Exists || string(got.Resource) != "null" {
				t.Fatal("404 lost", err)
			}
		} else if err == nil || got.Exists || len(got.Resource) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
			t.Fatal("failure accepted", status, err)
		}
		if *calls != 1 {
			t.Fatal("retried", status, *calls)
		}
	}
}

func TestGoogleTeardownInstanceInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime", "zone"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if mode == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := inheritedRoleHTTPResponse(req, teardownInstanceFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownInstanceTarget()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "canceled":
				cancel()
			case "deadline":
				c.commandTimeout = 30 * time.Millisecond
			case "foreign-account":
				target.Account = "foreign@example.com"
			case "zone":
				target.Scope = "asia-south1"
			case "runtime":
				runtime.root += "-foreign"
			}
			got, err := c.teardownReader(ctx, runtime)(target)
			if err == nil || got.Exists || len(got.Resource) != 0 || len(commandLog(t, sdk)) != before {
				t.Fatal("failure accepted or fallback", err)
			}
			want := 0
			if mode == "deadline" || mode == "body" {
				want = 1
			}
			if calls != want {
				t.Fatal("bad dispatch count", calls, want)
			}
			if mode == "body" && !closed {
				t.Fatal("body leaked")
			}
		})
	}
}

func TestGoogleTeardownInstanceHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "zone", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownInstanceHTTP{target: teardownInstanceTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownInstanceFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a/instances/9007199254740993", nil)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.example"
			case "query":
				req.URL.RawQuery = "fields=id"
			case "selector":
				req.URL.Path = "/compute/v1/projects/example-project/zones/asia-south1-a/instances/example-instance"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "zone":
				req.URL.Path = "/compute/v1/projects/example-project/zones/us-central1-a/instances/9007199254740993"
			case "repeat":
				res, err := transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				if err = res.Body.Close(); err != nil {
					t.Fatal(err)
				}
			}
			got, err := transport.RoundTrip(req)
			want := 0
			if mode == "repeat" {
				want = 1
			}
			if err == nil || got != nil || calls != want {
				t.Fatal("unbound request dispatched", calls)
			}
		})
	}
}

// Expected values were captured from the pinned SDK independently of this Go
// normalizer. Use JSON numbers to keep the comparison lossless.
func TestGoogleTeardownInstanceSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_instance_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name     string
		Input    json.RawMessage
		Accepted bool
		Output   json.RawMessage
	}
	if err = json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			r, calls := teardownInstanceReaderFixture(t, string(row.Input), 200)
			got, err := r.teardownInstance(context.Background(), teardownInstanceTarget())
			if *calls != 1 {
				t.Fatal("retry", *calls)
			}
			if !row.Accepted {
				if err == nil || got.Exists || len(got.Resource) != 0 {
					t.Fatal("SDK rejection lost")
				}
				return
			}
			if err != nil || !got.Exists {
				t.Fatal("SDK acceptance lost", err)
			}
			decode := func(raw []byte) any {
				d := json.NewDecoder(bytes.NewReader(raw))
				d.UseNumber()
				var v any
				if err := d.Decode(&v); err != nil {
					t.Fatal(err)
				}
				return v
			}
			if !reflect.DeepEqual(decode(got.Resource), decode(row.Output)) {
				t.Fatal("SDK representation changed", string(got.Resource), string(row.Output))
			}
		})
	}
}

func TestGoogleTeardownInstanceMalformed(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `[]`, `{"id":"1","id":"2","name":"example-vm"}`, `{"id":"18446744073709551616","name":"example-vm"}`, `{"id":1.5,"name":"example-vm"}`, `{"id":"1","name":"example-vm","deletionProtection":"false"}`, `{"id":"1","name":"example-vm","disks":[{"autoDelete":"false"}]}`, `{"id":"1","name":"example-vm","scheduling":{"minNodeCpus":1.5}}`, teardownInstanceFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownInstanceReaderFixture(t, raw, 200)
		got, err := r.teardownInstance(context.Background(), teardownInstanceTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed accepted", err)
		}
	}
}

func TestGoogleTeardownInstanceAndOriginalDisks(t *testing.T) {
	modes := []string{"delete", "absent", "protected", "missing-protection", "empty-disks", "missing-disks", "foreign-attachment", "auto-delete", "missing-auto-delete", "replaced-disk", "wrong-disk-created", "foreign-disk-user", "wrong-disk-zone", "missing-disk", "duplicate-attachment", "wrong-vm-id", "wrong-vm-created", "wrong-vm-zone", "denied", "protection-disable", "protection-already-disabled", "protection-still-enabled", "protection-late-id"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			vm := review.Resources[2]
			disk := provision.TeardownResource{Kind: "compute-disk", Step: "data-disk", Name: "example-disk", ID: "7007", Location: vm.Location, Created: vm.Created}
			review.Resources = []provision.TeardownResource{vm, disk}
			prefix := "https://www.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a"
			attached := map[string]any{"source": prefix + "/disks/" + disk.Name, "autoDelete": false}
			v := model.resources[tdKey("compute-instance", vm.ID)]
			v["disks"] = []any{attached}
			d := map[string]any{"id": disk.ID, "name": disk.Name, "creationTimestamp": disk.Created, "zone": prefix, "users": []string{prefix + "/instances/" + vm.Name}}
			model.resources[tdKey("compute-disk", disk.ID)] = d
			if strings.HasPrefix(mode, "protection-") {
				vm.Kind, vm.Step = "compute-instance-protection", "instance-protection"
				v["deletionProtection"] = mode != "protection-already-disabled"
			}
			switch mode {
			case "protected":
				v["deletionProtection"] = true
			case "missing-protection":
				delete(v, "deletionProtection")
			case "empty-disks":
				v["disks"] = []any{}
			case "missing-disks":
				delete(v, "disks")
			case "foreign-attachment":
				attached["source"] = prefix + "/disks/foreign"
			case "auto-delete":
				attached["autoDelete"] = true
			case "missing-auto-delete":
				delete(attached, "autoDelete")
			case "replaced-disk":
				d["id"] = "9999"
			case "wrong-disk-created":
				d["creationTimestamp"] = "2026-10-08T00:00:00Z"
			case "foreign-disk-user":
				d["users"] = []string{prefix + "/instances/foreign"}
			case "wrong-disk-zone":
				d["zone"] = prefix + "-foreign"
			case "missing-disk":
				delete(model.resources, tdKey("compute-disk", disk.ID))
			case "duplicate-attachment":
				v["disks"] = []any{attached, attached}
			case "wrong-vm-id":
				v["id"] = "9999"
			case "wrong-vm-created":
				v["creationTimestamp"] = "2026-10-08T00:00:00Z"
			case "wrong-vm-zone":
				v["zone"] = prefix + "-foreign"
			case "protection-still-enabled":
				model.lingering = vm.Step
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			vmCalls, diskCalls := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != "GET" || req.URL.RawQuery != "" {
					t.Fatal("unsafe read")
				}
				var row map[string]any
				var exists bool
				switch req.URL.Path {
				case "/compute/v1/projects/example-project/zones/asia-south1-a/instances/7006":
					vmCalls++
					row, exists = model.resources[tdKey("compute-instance", "7006")]
					if mode == "absent" {
						exists = false
					}
					if mode == "denied" {
						return inheritedRoleHTTPResponse(req, "{}", 403), nil
					}
					if mode == "protection-late-id" && vmCalls > 1 {
						row["id"] = "9999"
					}
				case "/compute/v1/projects/example-project/zones/asia-south1-a/disks/7007":
					diskCalls++
					row, exists = model.resources[tdKey("compute-disk", "7007")]
				default:
					t.Fatal("unbound read", req.URL.Path)
				}
				if !exists {
					return inheritedRoleHTTPResponse(req, "{}", 404), nil
				}
				raw, err := json.Marshal(row)
				if err != nil {
					t.Fatal(err)
				}
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ops := model.ops()
			oldRead := ops.read
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "compute-instance" || target.Kind == "compute-disk" {
					return c.teardownReader(context.Background(), runtime)(target)
				}
				return oldRead(target)
			}
			state, err := teardownResource(context.Background(), ops, teardownTarget{Account: review.Account, Project: review.Project}, vm, review.Resources)
			removes := strings.Count(strings.Join(model.log, "\n"), "remove:")
			switch mode {
			case "delete":
				if err != nil || state != "deleted" || removes != 1 || vmCalls != 3 || diskCalls != 1 {
					t.Fatal(state, err, removes, vmCalls, diskCalls)
				}
			case "absent":
				if err != nil || state != "absent" || removes != 0 || vmCalls != 2 || diskCalls != 0 {
					t.Fatal(state, err, removes)
				}
			case "protection-disable":
				if err != nil || state != "protection-disabled" || removes != 1 || vmCalls != 3 || diskCalls != 3 {
					t.Fatal(state, err, removes, vmCalls, diskCalls)
				}
			case "protection-already-disabled":
				if err != nil || state != "already-disabled" || removes != 0 || vmCalls != 2 || diskCalls != 2 {
					t.Fatal(state, err, removes)
				}
			case "protection-still-enabled", "protection-late-id":
				if err == nil || removes != 1 || len(model.records) != 0 {
					t.Fatal("unsafe protection proof", state, err, removes)
				}
			default:
				if err == nil || removes != 0 || len(model.records) != 0 {
					t.Fatal("unsafe deletion admitted", mode, state, err, removes)
				}
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("legacy fallback")
			}
		})
	}
}
