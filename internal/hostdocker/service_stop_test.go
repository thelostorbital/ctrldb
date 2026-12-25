// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// savedCopy is what a journal reads back. The host compares it with the live
// value using ==, so the fakes here do too.
func savedCopy[T any](value T) T {
	var saved T
	raw, err := json.Marshal(value)
	if err != nil || json.Unmarshal(raw, &saved) != nil {
		panic("record fixture does not encode")
	}
	return saved
}

type stopJournal struct {
	fault                  string
	intent                 ServiceStopIntent
	written                atomic.Bool
	checks, signals, stops int
}

func (j *stopJournal) BeforeServiceStop(_ context.Context, i ServiceStopIntent) error {
	j.intent = i
	if j.fault == "refused" {
		return errEngine
	}
	j.written.Store(true)
	return nil
}
func (j *stopJournal) RevalidateServiceStop(_ context.Context, i ServiceStopIntent) error {
	j.checks++
	if !j.written.Load() || i != savedCopy(j.intent) || j.fault == "revalidate" || (j.fault == "lost ownership" && j.checks > 1) {
		return errEngine
	}
	return nil
}
func (j *stopJournal) RevalidateServiceStopped(_ context.Context, i ServiceStopIntent) error {
	if j.stops != 1 || i != savedCopy(j.intent) || j.fault == "revalidate" {
		return errEngine
	}
	return nil
}
func (j *stopJournal) RecordServiceStopSignal(_ context.Context, r ServiceStopSignalReceipt) error {
	j.signals++
	if r != savedCopy(r) || r.Intent != j.intent || j.fault == "signal record" {
		return errEngine
	}
	return nil
}
func (j *stopJournal) RecordServiceStopped(_ context.Context, r ServiceStoppedReceipt) error {
	j.stops++
	if r != savedCopy(r) || r.Signal.Intent != j.intent || j.fault == "stop record" {
		return errEngine
	}
	return nil
}

func TestServiceStopUsesOneFixedSignalAndSeparateCleanExit(t *testing.T) {
	for _, kind := range []string{"mongodb", "pbm"} {
		for _, fault := range []string{"", "pending", "refused", "revalidate", "lost ownership", "wrong ID", "changed process", "changed mount", "disconnect", "signal record", "stop record", "exit error", "OOM", "exec", "old exit", "changed start", "restart policy", "recheck/running", "recheck/finish", "recheck/start", "recheck/created", "recheck/mount", "recheck/ownership", "recheck/cancel"} {
			t.Run(kind+"/"+fault, func(t *testing.T) {
				mongoService, pbmService := serviceFixture(t), pbmServiceFixture(t)
				body, name, entrypoint, image, digest, signal, schema := mongoService.body, mongoService.name, "/usr/bin/mongod", host.MongoImageConfigDigest, mongoService.digest, "SIGTERM", "HostMongoServiceCreationV1"
				if kind == "pbm" {
					body, name, entrypoint, image, digest, signal, schema = pbmService.body, pbmService.name, "pbm-agent", host.PBMImageConfigDigest, pbmService.digest, "SIGINT", "HostPBMServiceCreationV1"
				}
				created, started := time.Now().UTC().Round(0).Add(-time.Hour), time.Now().UTC().Round(0).Add(-time.Minute)
				journal := &stopJournal{fault: fault}
				var posts, reads atomic.Int32
				var finished, rechecking atomic.Bool
				var finishedAt atomic.Value
				finished.Store(fault != "pending")
				socket, connections := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/version":
						_, _ = io.WriteString(w, versionResponse)
					case api + "/info":
						_, _ = io.WriteString(w, infoResponse)
					case api + "/containers/" + testID + "/json":
						read := reads.Add(1)
						fixture := createdInspection(t, Job{body: body, name: name})
						fixture["Path"], fixture["Image"], fixture["Created"] = entrypoint, image, created.Format(time.RFC3339Nano)
						if kind == "mongodb" {
							fixture["Mounts"].([]any)[0].(map[string]any)["RW"] = true
						}
						state := fixture["State"].(map[string]any)
						state["Status"], state["Running"], state["Pid"], state["StartedAt"] = "running", true, 123, started.Format(time.RFC3339Nano)
						if fault == "wrong ID" {
							fixture["Id"] = "wrong"
						}
						if fault == "changed process" && read >= 2 {
							state["Pid"] = 124
						}
						if fault == "changed mount" && read >= 2 {
							fixture["Mounts"].([]any)[0].(map[string]any)["Source"] = "/foreign"
						}
						if posts.Load() > 0 && finished.Load() {
							state["Status"], state["Running"], state["Pid"], state["FinishedAt"] = "exited", false, 0, finishedAt.Load().(string)
							switch fault {
							case "exit error":
								state["ExitCode"] = 1
							case "OOM":
								state["OOMKilled"] = true
							case "exec":
								fixture["ExecIDs"] = []string{"synthetic-exec"}
							case "old exit":
								state["FinishedAt"] = started.Add(time.Second).Format(time.RFC3339Nano)
							case "changed start":
								state["StartedAt"] = started.Add(time.Second).Format(time.RFC3339Nano)
							case "restart policy":
								fixture["HostConfig"].(map[string]any)["RestartPolicy"].(map[string]any)["Name"] = "always"
							}
						}
						if rechecking.Load() {
							switch fault {
							case "recheck/running":
								state["Status"], state["Running"], state["Pid"] = "running", true, 123
							case "recheck/finish":
								state["FinishedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
							case "recheck/start":
								state["StartedAt"] = started.Add(time.Second).Format(time.RFC3339Nano)
							case "recheck/created":
								fixture["Created"] = created.Add(time.Second).Format(time.RFC3339Nano)
							case "recheck/mount":
								fixture["Mounts"].([]any)[0].(map[string]any)["Source"] = "/foreign"
							}
						}
						if json.NewEncoder(w).Encode(fixture) != nil {
							t.Error("encode failed")
						}
					case api + "/containers/" + testID + "/kill":
						finishedAt.Store(time.Now().UTC().Format(time.RFC3339Nano))
						posts.Add(1)
						if r.Method != "POST" || r.URL.RawQuery != "signal="+signal || !journal.written.Load() {
							t.Error("unapproved signal or target")
						}
						if fault == "disconnect" {
							conn, _, err := w.(http.Hijacker).Hijack()
							if err != nil {
								t.Error(err)
								return
							}
							_ = conn.Close()
							return
						}
						w.WriteHeader(http.StatusNoContent)
					default:
						t.Error("unexpected request", r.Method, r.URL.Path)
						w.WriteHeader(http.StatusBadRequest)
					}
				})
				c, err := openFixture(context.Background(), socket)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				creation := ServiceCreationReceipt{Schema: schema, DaemonID: "fictional-daemon-id", ContainerID: testID, ServiceSHA256: digest, Name: name, ObservedAt: created.Add(time.Second)}
				until := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
				var capability ServiceStop
				if kind == "mongodb" {
					capability, err = c.PrepareMongoServiceStop(context.Background(), mongoService, creation, created, until, journal)
				} else {
					capability, err = c.PreparePBMServiceStop(context.Background(), pbmService, creation, created, until, journal)
				}
				if fault == "wrong ID" {
					if err == nil || posts.Load() != 0 {
						t.Fatal("wrong container accepted")
					}
					return
				}
				if err != nil {
					t.Fatal("prepare", err)
				}
				receipt, err := capability.Signal(context.Background())
				signalFails := fault == "refused" || fault == "revalidate" || fault == "changed process" || fault == "changed mount" || fault == "disconnect" || fault == "signal record"
				if (err != nil) != signalFails {
					t.Fatal("signal decision", err)
				}
				copy := capability
				if _, err := copy.Signal(context.Background()); err == nil {
					t.Fatal("signal replay accepted")
				}
				if signalFails {
					if receipt != (ServiceStopSignalReceipt{}) {
						t.Fatal("failed signal returned proof")
					}
					if _, _, err := capability.InspectStopped(context.Background()); err == nil {
						t.Fatal("ambiguous signal became stop proof")
					}
				} else {
					if receipt.Intent.Signal != signal || receipt.Intent.DaemonPID != c.PeerPID() || journal.signals != 1 {
						t.Fatal("missing durable signal")
					}
					out, pending, err := capability.InspectStopped(context.Background())
					if fault == "pending" {
						if err != nil || !pending || out != (ServiceStoppedReceipt{}) || journal.stops != 0 {
							t.Fatal("running became stopped")
						}
						finished.Store(true)
						out, pending, err = capability.InspectStopped(context.Background())
					}
					if fault == "" || fault == "pending" || strings.HasPrefix(fault, "recheck/") {
						if err != nil || pending || out.Signal != receipt || journal.stops != 1 {
							t.Fatal("clean exit not verified", err)
						}
						if err := copy.RecheckStopped(context.Background()); err != nil {
							t.Fatal("unchanged stopped service refused", err)
						}
						// The engine stop rechecks the exit minutes later, after the
						// permit to signal has expired.
						originalUntil := capability.state.until
						capability.state.until = time.Now().UTC().Add(-time.Second)
						if err := copy.RecheckStopped(context.Background()); err != nil {
							t.Fatal("expired signal permit refused an unchanged clean exit", err)
						}
						capability.state.until = originalUntil
						rechecking.Store(true)
						checkCtx, cancelCheck := context.WithCancel(context.Background())
						if fault == "recheck/ownership" {
							journal.fault = "revalidate"
						}
						if fault == "recheck/cancel" {
							cancelCheck()
						}
						checkErr := copy.RecheckStopped(checkCtx)
						cancelCheck()
						if (checkErr != nil) != strings.HasPrefix(fault, "recheck/") {
							t.Fatal("still-stopped recheck decision", checkErr)
						}
						if checkErr != nil {
							rechecking.Store(false)
							journal.fault = ""
							before := reads.Load()
							if capability.RecheckStopped(context.Background()) == nil || reads.Load() != before {
								t.Fatal("failed recheck regained authority")
							}
						}
						if journal.signals != 1 || journal.stops != 1 {
							t.Fatal("recheck replayed outcome callback")
						}
					} else if err == nil || pending || out != (ServiceStoppedReceipt{}) {
						t.Fatal("unverified exit accepted", err)
					}
					before := reads.Load()
					if _, _, err := copy.InspectStopped(context.Background()); err == nil || reads.Load() != before {
						t.Fatal("terminal result replayed after completion/failure")
					}
				}
				expectedPosts := int32(1)
				if fault == "refused" || fault == "revalidate" || fault == "changed process" || fault == "changed mount" {
					expectedPosts = 0
				}
				if posts.Load() != expectedPosts || connections.Load() != 1 {
					t.Fatal("mutation retry or reconnect", posts.Load(), connections.Load())
				}
			})
		}
	}
}

func TestStoppedServiceDoesNotSatisfyOrdinaryJobExit(t *testing.T) {
	service := serviceFixture(t)
	fixture := createdInspection(t, Job{body: service.body, name: service.name})
	fixture["Path"] = "/usr/bin/mongod"
	fixture["Mounts"].([]any)[0].(map[string]any)["RW"] = true
	state := fixture["State"].(map[string]any)
	state["Status"] = "exited"
	state["StartedAt"] = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	state["FinishedAt"] = time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	data, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	binding := CreationReceipt{ContainerID: testID, DaemonID: "fictional-daemon-id"}
	if verifyContainerRecipeState(data, service.body, service.name, "/usr/bin/mongod", binding, "exited", true) != nil {
		t.Fatal("stopped service observation refused")
	}
	if verifyContainerRecipe(data, service.body, service.name, "/usr/bin/mongod", binding, "exited") == nil {
		t.Fatal("ordinary job exit policy relaxed")
	}
	observation, err := parseInspect(data, testID, binding.DaemonID)
	if err != nil {
		t.Fatal(err)
	}
	if _, exited := observation.Exit(); exited {
		t.Fatal("ordinary exit capability relaxed")
	}
}

func TestServiceStopReservationSharesProviderGate(t *testing.T) {
	service := serviceFixture(t)
	var reads atomic.Int32
	socket, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = io.WriteString(w, versionResponse)
		case api + "/info":
			_, _ = io.WriteString(w, infoResponse)
		default:
			reads.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	c, err := openFixture(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	now := time.Now().UTC()
	creation := ServiceCreationReceipt{Schema: "HostMongoServiceCreationV1", DaemonID: c.daemonID, ContainerID: testID, ServiceSHA256: service.digest, Name: service.name, ObservedAt: now.Add(-time.Minute)}
	// Pull owns this same gate for its full request, not just its preflight.
	c.gate <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err = c.PrepareMongoServiceStop(ctx, service, creation, creation.ObservedAt, now.Add(time.Minute).Truncate(time.Second), &stopJournal{})
	if err == nil || c.gatewayBound.Load() || reads.Load() != 0 {
		t.Fatal("maintenance reserved an occupied provider connection")
	}
	c.pullAttempted.Store(1)
	<-c.gate
	_, err = c.PrepareMongoServiceStop(context.Background(), service, creation, creation.ObservedAt, now.Add(time.Minute).Truncate(time.Second), &stopJournal{})
	if err == nil || c.gatewayBound.Load() || reads.Load() != 0 {
		t.Fatal("maintenance reused a pull connection")
	}
}
