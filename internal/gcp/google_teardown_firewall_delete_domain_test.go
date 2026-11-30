// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestGoogleTeardownFirewallDeleteAdmissionAndJournal(t *testing.T) {
	for _, schema := range []string{"DeploymentTeardownIntentV1", "RestoreCleanupIntentV1"} {
		for _, mode := range []string{"success-replay", "expired", "invalid-approval", "ownership", "intent", "result", "canceled-result"} {
			t.Run(schema+"/"+mode, func(t *testing.T) {
				directory, approval, _ := followupRecordsFixture(t)
				info, err := os.Lstat(directory.Path())
				if err != nil {
					t.Fatal(err)
				}
				journal := &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "migration-delete", records: map[string]deploymentLockJournalFile{}}
				r, calls := teardownFirewallDeleteFixtureReader(t, teardownFirewallDeleteFixture, 200)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if mode == "canceled-result" {
					base := r.base
					r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						res, e := base.RoundTrip(req)
						if req.URL.Host == "compute.googleapis.com" && e == nil {
							closed := new(bool)
							res.Body = teardownDeleteCaptureBody{Reader: res.Body, closed: closed, cancel: cancel}
						}
						return res, e
					})
				}
				c, runtime, sdk := googleSnapshotClientFixture(t, r)
				before := len(commandLog(t, sdk))
				at := approval.ValidUntil().Add(-time.Second)
				if !approval.ValidAt(at) {
					t.Fatal("invalid approval fixture")
				}
				c.clock = func() time.Time { return at }
				if mode == "expired" {
					at = approval.ValidUntil()
				}
				if mode == "invalid-approval" {
					approval = control.DeploymentApproval{}
				}
				if mode == "intent" || mode == "result" {
					if os.WriteFile(journal.path("rule-"+mode), []byte("preserved-existing-record"), 0600) != nil {
						t.Fatal("journal collision fixture")
					}
				}
				observed := 0
				observe := func(context.Context) (control.OwnershipEvidence, error) {
					observed++
					if mode == "ownership" {
						return control.OwnershipEvidence{}, errors.New("ownership lost")
					}
					return control.OwnershipEvidence{}, nil
				}
				remove := c.teardownRemover(ctx, runtime, approval, observe, journal.write, schema)
				got, err := remove("rule", teardownFirewallDeleteTarget())
				wantCalls := 0
				if mode == "success-replay" || mode == "result" || mode == "canceled-result" {
					wantCalls = 1
				}
				if *calls != wantCalls || len(commandLog(t, sdk)) != before {
					t.Fatal("admission bypass or legacy fallback", *calls)
				}
				if mode == "success-replay" {
					if err != nil || len(got) == 0 {
						t.Fatal("valid dispatch failed", err)
					}
					if _, err = remove("rule", teardownFirewallDeleteTarget()); err == nil || *calls != 1 {
						t.Fatal("durable intent failed to prevent replay")
					}
				} else if err == nil || len(got) != 0 {
					t.Fatal("failure accepted", mode)
				}
				if (mode == "expired" || mode == "invalid-approval") && observed != 0 {
					t.Fatal("approval failure reached ownership")
				}
				if mode == "success-replay" || mode == "canceled-result" {
					raw, e := os.ReadFile(journal.path("rule-result"))
					if e != nil {
						t.Fatal(e)
					}
					var record struct {
						Response  json.RawMessage
						Succeeded bool
					}
					if json.Unmarshal(raw, &record) != nil || record.Succeeded != (mode == "success-replay") || !strings.Contains(string(record.Response), "operation-fixture") {
						t.Fatal("result evidence lost")
					}
					intent, e := os.ReadFile(journal.path("rule-intent"))
					if e != nil || !strings.Contains(string(intent), schema) {
						t.Fatal("intent schema changed")
					}
				}
			})
		}
	}
}

func TestGoogleTeardownFirewallDeleteConnectedReadback(t *testing.T) {
	for _, mode := range []string{"success", "absent", "replaced", "wrong-operation-target", "poll-failure", "poll-error", "readback-failure", "lost-response"} {
		t.Run(mode, func(t *testing.T) {
			model, review := tdFixture()
			ops := model.ops()
			resource := provision.TeardownResource{Kind: "compute-firewall-application", Step: "application-firewall", Name: "fixture-rule", ID: "9007199254740995"}
			reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := reader.base
			present := mode != "absent"
			deletes := 0
			polls := 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				path := "/compute/v1/projects/example-project/global/firewalls/" + resource.ID
				if req.Method == "DELETE" {
					if req.URL.Path != path || !diskInsertRequestID.MatchString(req.URL.Query().Get("requestId")) {
						t.Fatal("mutation target drift")
					}
					deletes++
					present = false
					if mode == "lost-response" {
						return nil, errors.New("lost response")
					}
					target := resource.ID
					if mode == "wrong-operation-target" {
						target = "9007199254740997"
					}
					raw, _ := json.Marshal(map[string]any{"name": "operation-fixture", "targetId": target, "status": "PENDING"})
					return inheritedRoleHTTPResponse(req, string(raw), 200), nil
				}
				if req.Method != "GET" {
					t.Fatal("unexpected method")
				}
				if req.URL.Path == path {
					if mode == "readback-failure" && deletes > 0 {
						return inheritedRoleHTTPResponse(req, "{}", 403), nil
					}
					if !present {
						return inheritedRoleHTTPResponse(req, "{}", 404), nil
					}
					name := resource.Name
					if mode == "replaced" {
						name = "replacement-rule"
					}
					raw, _ := json.Marshal(map[string]string{"id": resource.ID, "name": name})
					return inheritedRoleHTTPResponse(req, string(raw), 200), nil
				}
				if req.URL.Path != "/compute/v1/projects/example-project/global/operations/operation-fixture" {
					t.Fatal("wrong operation observation")
				}
				polls++
				if mode == "poll-failure" {
					return inheritedRoleHTTPResponse(req, "{}", 403), nil
				}
				row := map[string]any{"name": "operation-fixture", "targetId": resource.ID, "status": "DONE"}
				if mode == "poll-error" {
					row["error"] = map[string]any{}
				}
				raw, _ := json.Marshal(row)
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			c, runtime, sdk := googleSnapshotClientFixture(t, reader)
			before := len(commandLog(t, sdk))
			ops.read = c.teardownReader(context.Background(), runtime)
			ops.remove = func(_ string, target teardownTarget) ([]byte, error) {
				return c.deleteTeardownResource(context.Background(), runtime, target)
			}
			state, err := teardownResource(context.Background(), ops, teardownTarget{Account: review.Account, Project: review.Project}, resource, []provision.TeardownResource{resource})
			switch mode {
			case "success":
				if err != nil || state != "deleted" || deletes != 1 || polls != 1 {
					t.Fatal(state, err, deletes, polls)
				}
			case "absent":
				if err != nil || state != "absent" || deletes != 0 {
					t.Fatal(state, err, deletes)
				}
			case "replaced":
				if err == nil || deletes != 0 {
					t.Fatal("replaced firewall deleted")
				}
			default:
				if err == nil || deletes != 1 {
					t.Fatal("failure hidden or deletion repeated", err, deletes)
				}
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("legacy fallback")
			}
		})
	}
}
