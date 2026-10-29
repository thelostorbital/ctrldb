// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleInstanceDiskDependency(t *testing.T) {
	for _, native := range []bool{false, true} {
		for _, attached := range []bool{false, true} {
			for _, fault := range []string{"none", "ID", "foreign user", "multiple users", "status", "unknown", "duplicate", "malformed", "denied", "operation", "canceled", "op ID", "op target", "op zone", "op request", "op HTTP", "op error", "op unknown", "op duplicate", "op null", "op malformed", "op denied", "op absent", "op quota", "op unavailable", "op oversized"} {
				label := map[bool]string{false: "legacy", true: "google"}[native] + "/" + map[bool]string{false: "unused", true: "attached"}[attached] + "/" + fault
				t.Run(label, func(t *testing.T) {
					attempt, operation, disk := diskInsertionFixture(t)
					_, body, err := provisionedDiskInputs(attempt.Account, attempt.Request, attempt.Disk, fixedClock())
					if err != nil {
						t.Fatal(err)
					}
					profile, err := matchProvisionedDisk([]byte(disk), attempt.Request, attempt.Disk, body)
					if err != nil {
						t.Fatal(err)
					}
					saved, err := json.Marshal(struct{ Disk json.RawMessage }{profile})
					if err != nil {
						t.Fatal(err)
					}
					op, err := parseDiskInsertion([]byte(operation), attempt, fixedClock())
					if err != nil {
						t.Fatal(err)
					}
					target := sdkDiskInsertTarget{Account: attempt.Account, Project: attempt.Request.Project, Zone: attempt.Request.Zone, RequestID: attempt.RequestID, Body: attempt.Request.Body}
					submission, err := parseDiskSubmission([]byte(strings.Replace(operation, `"id":"3001"`, `"kind":"compute#operation","id":"3001"`, 1)), target, attempt.DispatchedAt, fixedClock())
					if err != nil {
						t.Fatal(err)
					}
					raw := []byte(disk)
					vm := &instanceSubmission{target: sdkInstanceInsertTarget{Project: "example-project", Zone: "us-central1-a"}, instanceName: "ctrldb-example-vm", instanceID: "8101"}
					user := "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/ctrldb-example-vm"
					if attached {
						var fields map[string]json.RawMessage
						if json.Unmarshal(raw, &fields) != nil {
							t.Fatal("fixture")
						}

						fields["users"], _ = json.Marshal([]string{user})
						raw, _ = json.Marshal(fields)
					} else {
						vm = nil
					}
					second := string(raw)
					switch fault {
					case "ID":
						second = strings.Replace(second, `"id":"2001"`, `"id":"2999"`, 1)
					case "foreign user", "multiple users", "status":
						var fields map[string]json.RawMessage
						if json.Unmarshal(raw, &fields) != nil {
							t.Fatal("fixture")
						}
						if fault == "status" {
							fields["status"] = json.RawMessage(`"CREATING"`)
						} else {
							users := []string{strings.Replace(user, "ctrldb-example-vm", "foreign-vm", 1)}
							if fault == "multiple users" {
								users = append(users, user)
							}
							fields["users"], _ = json.Marshal(users)
						}
						b, _ := json.Marshal(fields)
						second = string(b)
					case "unknown":
						second = strings.TrimSuffix(second, "}") + `,"unexpected":true}`
					case "duplicate":
						second = strings.TrimSuffix(second, "}") + `,"id":"2001"}`
					case "malformed":
						second = `{`
					}
					operationSecond, operationStatus := operation, 200
					switch fault {
					case "op ID":
						operationSecond = strings.Replace(operation, `"id":"3001"`, `"id":"3999"`, 1)
					case "op target":
						operationSecond = strings.Replace(operation, `"targetId":"2001"`, `"targetId":"2999"`, 1)
					case "op zone":
						operationSecond = strings.ReplaceAll(operation, "us-central1-a", "us-central1-b")
					case "op request":
						operationSecond = strings.ReplaceAll(operation, attempt.RequestID, "11111111-1111-4111-8111-111111111111")
					case "op HTTP":
						operationSecond = `{"httpErrorStatusCode":403,` + operation[1:]
					case "op error":
						operationSecond = `{"error":{"errors":[{"message":"sensitive detail"}]},` + operation[1:]
					case "op unknown":
						operationSecond = `{"unexpected":true,` + operation[1:]
					case "op duplicate":
						operationSecond = `{"id":"3001",` + operation[1:]
					case "op null":
						operationSecond = `{"httpErrorMessage":null,` + operation[1:]
					case "op malformed":
						operationSecond = `{`
					case "op denied":
						operationStatus = 403
					case "op absent":
						operationStatus = 404
					case "op quota":
						operationStatus = 429
					case "op unavailable":
						operationStatus = 503
					case "op oversized":
						operationSecond = strings.Repeat("x", int(readStdoutLimit)+1)
					}
					r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", attempt.Account), identityProjectFixture, 200)
					base, calls, operationCalls := r.base, 0, 0
					r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Host != "compute.googleapis.com" {
							return base.RoundTrip(req)
						}
						if strings.Contains(req.URL.Path, "/operations/") {
							operationCalls++
							if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example" || req.URL.Query().Get("fields") != diskInsertionProjection || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" || operationCalls > 2 {
								t.Fatal("original operation scope or retries")
							}
							if operationCalls == 2 {
								return inheritedRoleHTTPResponse(req, operationSecond, operationStatus), nil
							}
							return inheritedRoleHTTPResponse(req, operation, 200), nil
						}
						calls++
						if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/disks/2001" || req.URL.Query().Get("fields") != provisionedDiskProjection || len(req.URL.Query()) != 1 || calls > 2 {
							t.Fatal("disk scope or retries")
						}
						body, status := string(raw), 200
						if calls == 2 {
							body = second
							if fault == "denied" {
								body, status = `{"error":{"message":"sensitive detail"}}`, 403
							}
						}
						return inheritedRoleHTTPResponse(req, body, status), nil
					})
					c, sdk := testReadClient(t, "valid", 5*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
					if native {
						c.googleIdentity = r
					}
					c.reuseIdentities()
					scriptResponseSequence(t, sdk, "compute_disks_describe_2001", string(raw), second)
					if !native && fault == "denied" {
						scriptResponse(t, sdk, "compute_disks_describe_2001.2", "denied", 23)
					}
					scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", operation, operationSecond)
					if !native && operationStatus != 200 {
						scriptResponse(t, sdk, "compute_operations_describe_operation-example.2", "sensitive detail", 23)
					}
					original := deploymentDiskResult{request: attempt.Request, submission: submission, observation: diskInsertionObservation{operation: op, disk: ProvisionedDiskObservation{data: saved}}}
					p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, disks: map[string]deploymentDiskResult{"boot-disk": original}}
					common := commandContext{account: attempt.Account, project: attempt.Request.Project, projectNumber: "123456789", zone: attempt.Request.Zone}
					first, err := p.instanceDiskDependency(context.Background(), common, "boot-disk", vm)
					if err != nil || !bytes.Equal(first, raw) {
						t.Fatal("original dependency bytes", err)
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					if fault == "canceled" {
						cancel()
					}
					if fault == "operation" {
						original.observation.operation = []byte(`{`)
						p.disks["boot-disk"] = original
					}
					last, err := p.instanceDiskDependency(ctx, common, "boot-disk", vm)
					if (err == nil) != (fault == "none") || err != nil && (len(last) != 0 || strings.Contains(err.Error(), "sensitive")) {
						t.Fatal("unsafe dependency decision", err)
					}
					if fault == "none" && !bytes.Equal(last, raw) {
						t.Fatal("raw attachment evidence changed")
					}
					want := 2
					if fault == "canceled" || fault == "operation" || strings.HasPrefix(fault, "op ") {
						want = 1
					}
					log := strings.Join(providerCommandLog(t, sdk), "\n")
					if native {
						wantOperations := 2
						if fault == "canceled" {
							wantOperations = 1
						}
						if calls != want || operationCalls != wantOperations || strings.Contains(log, "compute disks describe") || strings.Contains(log, "compute operations describe") {
							t.Fatal("native freshness or fallback", calls)
						}
					} else if strings.Count(log, "compute disks describe 2001") != want {
						t.Fatal("legacy freshness")
					}
				})
			}
		}
	}
}
