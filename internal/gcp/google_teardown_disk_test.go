// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

const teardownDiskFixture = `{"id":"9007199254740993","name":"example-disk","sizeGb":"100","users":["https://compute.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a/instances/example-vm"],"creationTimestamp":"2026-10-07T00:00:00Z","zone":"https://compute.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a","futureField":"fictional"}`

func teardownDiskTarget() teardownTarget {
	return teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "compute-disk", Scope: "asia-south1-a", Name: "9007199254740993"}
}

func teardownDiskReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "compute.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/compute/v1/projects/example-project/zones/asia-south1-a/disks/9007199254740993" || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound teardown request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleTeardownDiskFullFreshObservation(t *testing.T) {
	r, calls := teardownDiskReaderFixture(t, teardownDiskFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	for range 2 {
		got, err := c.teardownReader(context.Background(), runtime)(teardownDiskTarget())
		var resource map[string]any
		if err != nil || !got.Exists || decodeVersionJSON(got.Resource, &resource) != nil || resource["id"] != "9007199254740993" || resource["futureField"] != "fictional" || resource["sizeGb"] != "100" {
			t.Fatal("full response changed", err)
		}
		got.Resource[0] = 0
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("cached or SDK read")
	}
}

func TestGoogleTeardownDiskOnly404Absent(t *testing.T) {
	for _, status := range []int{204, 206, 302, 400, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := teardownDiskReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.teardownDisk(context.Background(), teardownDiskTarget())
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

func TestGoogleTeardownDiskSDKProjection(t *testing.T) {
	pairs := [][2]string{
		{`{"id":9007199254740993,"name":"example-disk","sizeGb":100,"users":[],"status":"FUTURE","futureField":false}`, `{"id":"9007199254740993","name":"example-disk","sizeGb":"100","status":"FUTURE","futureField":false}`},
		{`{"id":"00124","name":"example-disk","licenseCodes":[9007199254740993],"physicalBlockSizeBytes":4096}`, `{"id":"124","name":"example-disk","licenseCodes":["9007199254740993"],"physicalBlockSizeBytes":"4096"}`},
		{`{"id":"124","name":"example-disk","sizeGb":null,"licenses":null}`, `{"id":"124","name":"example-disk"}`},
	}
	for _, p := range pairs {
		r, calls := teardownDiskReaderFixture(t, p[0], 200)
		got, err := r.teardownDisk(context.Background(), teardownDiskTarget())
		var actual, expected any
		if err != nil || !got.Exists || *calls != 1 || decodeVersionJSON(got.Resource, &actual) != nil || decodeVersionJSON([]byte(p[1]), &expected) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatal("SDK semantics changed", err, string(got.Resource))
		}
	}
}

func TestGoogleTeardownDiskRejectsMalformed(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `[]`, `{"id":"1","id":"2","name":"example-disk"}`, `{"id":"18446744073709551616","name":"example-disk"}`, `{"id":1.5,"name":"example-disk"}`, `{"id":"1","name":"example-disk","users":[null]}`, `{"id":"1","name":"example-disk","sizeGb":"9223372036854775808"}`, `{"id":"1","name":"example-disk","licenseCodes":[null]}`, `{"id":"1","name":"example-disk","guestOsFeatures":[null]}`, `{"id":"1","name":"example-disk","zone":false}`, teardownDiskFixture + `{}`, strings.Repeat(" ", int(readStdoutLimit)+1)} {
		r, calls := teardownDiskReaderFixture(t, raw, 200)
		got, err := r.teardownDisk(context.Background(), teardownDiskTarget())
		if err == nil || got.Exists || len(got.Resource) != 0 || *calls != 1 {
			t.Fatal("malformed observation accepted", err, *calls)
		}
	}
}

func TestGoogleTeardownDiskInterruption(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "body", "foreign-account", "runtime"} {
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
				res := inheritedRoleHTTPResponse(req, teardownDiskFixture, 200)
				if mode == "body" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				return res, nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			target := teardownDiskTarget()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "canceled":
				cancel()
			case "deadline":
				c.commandTimeout = 30 * time.Millisecond
			case "foreign-account":
				target.Account = "foreign@example.com"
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

func TestGoogleTeardownDiskHTTPRejectsUnboundRequests(t *testing.T) {
	for _, mode := range []string{"method", "host", "query", "selector", "range", "override", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleTeardownDiskHTTP{target: teardownDiskTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, teardownDiskFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://compute.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a/disks/9007199254740993", nil)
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
				req.URL.Path = "/compute/v1/projects/example-project/zones/asia-south1-a/disks/example-disk"
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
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

func TestGoogleTeardownDiskInstanceRejectsDrift(t *testing.T) {
	for _, failure := range []string{"", "foreign-attachment", "auto-delete", "missing-auto-delete", "replaced-disk", "wrong-created", "foreign-user", "wrong-zone", "missing-disk", "duplicate-attachment"} {
		t.Run(failure, func(t *testing.T) {
			m, review := tdFixture()
			vm := review.Resources[2]
			disk := provision.TeardownResource{Kind: "compute-disk", Step: "data-disk", Name: "ctrldb-staging-data", ID: "7007", Location: vm.Location, Created: vm.Created}
			review.Resources = []provision.TeardownResource{vm, disk}
			prefix := "https://www.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a"
			attached := map[string]any{"source": prefix + "/disks/" + disk.Name, "autoDelete": false}
			m.resources[tdKey("compute-instance", vm.ID)]["disks"] = []any{attached}
			d := map[string]any{"id": disk.ID, "name": disk.Name, "creationTimestamp": disk.Created, "zone": prefix, "users": []string{prefix + "/instances/" + vm.Name}}
			m.resources[tdKey("compute-disk", disk.ID)] = d
			switch failure {
			case "foreign-attachment":
				attached["source"] = prefix + "/disks/foreign"
			case "auto-delete":
				attached["autoDelete"] = true
			case "missing-auto-delete":
				delete(attached, "autoDelete")
			case "replaced-disk":
				d["id"] = "9999"
			case "wrong-created":
				d["creationTimestamp"] = "2026-10-08T00:00:00Z"
			case "foreign-user":
				d["users"] = []string{prefix + "/instances/foreign"}
			case "wrong-zone":
				d["zone"] = prefix + "-other"
			case "missing-disk":
				delete(m.resources, tdKey("compute-disk", disk.ID))
			case "duplicate-attachment":
				m.resources[tdKey("compute-instance", vm.ID)]["disks"] = []any{attached, attached}
			}
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			transport := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return transport.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/asia-south1-a/disks/7007" || req.URL.RawQuery != "" {
					t.Fatal("unbound disk observation")
				}
				row, exists := m.resources[tdKey("compute-disk", disk.ID)]
				if !exists {
					return inheritedRoleHTTPResponse(req, `{}`, 404), nil
				}
				raw, _ := json.Marshal(row)
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			client, runtime, sdk := googleSnapshotClientFixture(t, r)
			before := len(commandLog(t, sdk))
			ops := m.ops()
			oldRead := ops.read
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "compute-disk" {
					return client.teardownReader(context.Background(), runtime)(target)
				}
				return oldRead(target)
			}
			got, err := runTeardown(context.Background(), ops, review)
			if len(commandLog(t, sdk)) != before {
				t.Fatal("legacy fallback")
			}
			if failure == "" && calls == 0 {
				t.Fatal("native disk boundary bypassed")
			}
			if failure == "" {
				if err != nil || len(got) != 2 {
					t.Fatal(got, err, m.log)
				}
				return
			}
			if err == nil || strings.Contains(strings.Join(m.log, ","), "remove:") {
				t.Fatal("unsafe disk state accepted", err, m.log)
			}
		})
	}
}
