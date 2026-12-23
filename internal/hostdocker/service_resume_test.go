// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

type resumeJournal struct {
	cancel                  context.CancelFunc
	fault                   string
	intent                  ServiceResumeIntent
	checks, starts, running int
	resumed                 ServiceResumedReceipt
	observations            int
}

func (j *resumeJournal) BeforeServiceResume(_ context.Context, i ServiceResumeIntent) error {
	j.intent = i
	if j.fault == "cancel admission" {
		j.cancel()
	}
	if j.fault == "refused" {
		return errEngine
	}
	return nil
}
func (j *resumeJournal) RevalidateServiceResume(_ context.Context, i ServiceResumeIntent) error {
	j.checks++
	if i != savedCopy(j.intent) || j.fault == "revalidate" || (j.fault == "lost ownership" && j.checks > 1) {
		return errEngine
	}
	return nil
}
func (j *resumeJournal) RecordServiceResume(_ context.Context, r ServiceResumeReceipt) error {
	j.starts++
	if j.fault == "cancel record" {
		j.cancel()
	}
	if r != savedCopy(r) || r.Intent != j.intent || j.fault == "start record" {
		return errEngine
	}
	return nil
}
func (j *resumeJournal) RecordServiceResumed(_ context.Context, r ServiceResumedReceipt) error {
	j.running++
	if r.Start.Intent != j.intent || j.fault == "running record" {
		return errEngine
	}
	j.resumed = r
	return nil
}

func (j *resumeJournal) RevalidateResumedObservation(_ context.Context, r ServiceResumedReceipt, until time.Time) error {
	j.observations++
	if r != savedCopy(j.resumed) || !time.Now().Before(until) || j.fault == "observe owner" ||
		(j.fault == "observe lost" && j.observations > 1) {
		return errEngine
	}
	return nil
}

func resumeStopFixture(kind, name, digest string) ServiceStoppedReceipt {
	now := time.Now().UTC().Round(0).Add(-time.Hour)
	cs, rs, signal := "HostMongoServiceCreationV1", "HostMongoServiceRunningV1", "SIGTERM"
	if kind == "pbm" {
		cs, rs, signal = "HostPBMServiceCreationV1", "HostPBMServiceRunningV1", "SIGINT"
	}
	c := ServiceCreationReceipt{Schema: cs, DaemonID: "fictional-daemon-id", ContainerID: testID, ServiceSHA256: digest, Name: name, ObservedAt: now.Add(time.Second)}
	r := ServiceRunningReceipt{rs, c, now, now.Add(2 * time.Second), 123, now.Add(time.Minute)}
	i := ServiceStopIntent{"HostServiceStopIntentV1", kind, 42, r, signal, now.Add(5 * time.Minute).Truncate(time.Second)}
	return ServiceStoppedReceipt{"HostServiceStoppedV1", ServiceStopSignalReceipt{"HostServiceStopSignalV1", i, now.Add(61 * time.Second)}, now.Add(62 * time.Second), now.Add(63 * time.Second)}
}

func TestServiceResumeRequiresOriginalCleanStopAndFreshAuthority(t *testing.T) {
	for _, kind := range []string{"mongodb", "pbm"} {
		for _, fault := range []string{"", "wrong ID", "changed process", "changed mount", "changed finish", "refused", "revalidate", "disconnect", "already running", "start record", "lost ownership", "old start", "another run", "future start", "running mount", "exit error", "running record", "cancel before", "cancel admission", "cancel record", "expired", "recheck PID", "recheck start", "recheck mount", "recheck owner", "recheck cancel", "recheck expiry", "observe extended", "observe PID", "observe start", "observe mount", "observe owner", "observe lost", "observe closed", "observe nil", "observe expired", "observe too long"} {
			t.Run(kind+"/"+fault, func(t *testing.T) {
				mongo, pbm := serviceFixture(t), pbmServiceFixture(t)
				body, name, digest, entrypoint, image := mongo.body, mongo.name, mongo.digest, "/usr/bin/mongod", host.MongoImageConfigDigest
				if kind == "pbm" {
					body, name, digest, entrypoint, image = pbm.body, pbm.name, pbm.digest, "pbm-agent", host.PBMImageConfigDigest
				}
				stopped := resumeStopFixture(kind, name, digest)
				old := stopped.Signal.Intent.Running
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				journal := &resumeJournal{fault: fault, cancel: cancel}
				var mu sync.Mutex
				var posts, reads int
				var started time.Time
				socket, connections := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/version":
						_, _ = io.WriteString(w, versionResponse)
					case api + "/info":
						_, _ = io.WriteString(w, infoResponse)
					case api + "/containers/" + testID + "/json":
						reads++
						fixture := createdInspection(t, Job{body: body, name: name})
						fixture["Path"], fixture["Image"], fixture["Created"] = entrypoint, image, old.ProviderCreatedAt.Format(time.RFC3339Nano)
						if kind == "mongodb" {
							fixture["Mounts"].([]any)[0].(map[string]any)["RW"] = true
						}
						state := fixture["State"].(map[string]any)
						state["Status"], state["StartedAt"], state["FinishedAt"] = "exited", old.ProviderStartedAt.Format(time.RFC3339Nano), stopped.ProviderFinishedAt.Format(time.RFC3339Nano)
						if fault == "wrong ID" {
							fixture["Id"] = "wrong"
						}
						if reads >= 2 {
							switch fault {
							case "changed process":
								state["StartedAt"] = old.ProviderStartedAt.Add(time.Second).Format(time.RFC3339Nano)
							case "changed finish":
								state["FinishedAt"] = stopped.ProviderFinishedAt.Add(time.Second).Format(time.RFC3339Nano)
							case "changed mount":
								fixture["Mounts"].([]any)[0].(map[string]any)["Source"] = "/foreign"
							}
						}
						if posts > 0 {
							state["Status"], state["Running"], state["Pid"], state["StartedAt"], state["FinishedAt"] = "running", true, 456, started.Format(time.RFC3339Nano), stopped.ProviderFinishedAt.Format(time.RFC3339Nano)
							switch fault {
							case "another run":
								state["FinishedAt"] = stopped.ProviderFinishedAt.Add(time.Second).Format(time.RFC3339Nano)
							case "old start":
								state["StartedAt"] = old.ProviderStartedAt.Format(time.RFC3339Nano)
							case "future start":
								state["StartedAt"] = time.Now().Add(time.Hour).Format(time.RFC3339Nano)
							case "running mount":
								fixture["Mounts"].([]any)[0].(map[string]any)["Source"] = "/foreign"
							case "exit error":
								state["ExitCode"] = 1
							}
							if reads >= 4 {
								switch fault {
								case "recheck PID", "observe PID":
									state["Pid"] = 457
								case "recheck start", "observe start":
									state["StartedAt"] = started.Add(time.Nanosecond).Format(time.RFC3339Nano)
								case "recheck mount", "observe mount":
									fixture["Mounts"].([]any)[0].(map[string]any)["Source"] = "/foreign"
								}
							}
						}
						if json.NewEncoder(w).Encode(fixture) != nil {
							t.Error("encode")
						}
					case api + "/containers/" + testID + "/start":
						posts++
						started = time.Now().UTC()
						if r.Method != http.MethodPost || r.URL.RawQuery != "" {
							t.Error("unexpected mutation")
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
						if fault == "already running" {
							w.WriteHeader(http.StatusNotModified)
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
				until := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
				var capability ServiceResume
				if kind == "mongodb" {
					capability, err = c.PrepareMongoServiceResume(context.Background(), mongo, stopped, until, journal)
				} else {
					capability, err = c.PreparePBMServiceResume(context.Background(), pbm, stopped, until, journal)
				}
				if fault == "wrong ID" {
					if err == nil {
						t.Fatal("wrong ID accepted")
					}
					return
				}
				if err != nil {
					t.Fatal("prepare", err)
				}
				if fault == "cancel before" {
					cancel()
				}
				if fault == "expired" {
					capability.state.until = time.Now().UTC().Add(-time.Second)
				}
				start, err := capability.Start(ctx)
				preFail := fault == "cancel before" || fault == "cancel admission" || fault == "expired" || fault == "changed process" || fault == "changed finish" || fault == "changed mount" || fault == "refused" || fault == "revalidate"
				startFail := preFail || fault == "cancel record" || fault == "disconnect" || fault == "already running" || fault == "start record"
				if (err != nil) != startFail {
					t.Fatal("start decision", err)
				}
				copy := capability
				if _, err := copy.Start(context.Background()); err == nil {
					t.Fatal("start replay")
				}
				out, err := capability.InspectRunning(context.Background())
				if strings.HasPrefix(fault, "observe ") {
					if err != nil || out.Start != start || out.Running.Creation != old.Creation {
						t.Fatal("initial running evidence", err)
					}
					// Simulate expiration of the original start capability. A new
					// observation must neither alter that deadline nor reenable POST.
					expired := time.Now().UTC().Add(-time.Second)
					capability.state.until = expired
					observeUntil := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
					var authority ServiceResumeObservationAuthority = journal
					switch fault {
					case "observe closed":
						c.Close()
					case "observe nil":
						authority = nil
					case "observe expired":
						observeUntil = expired.Truncate(time.Second)
					case "observe too long":
						observeUntil = time.Now().UTC().Add(6 * time.Minute).Truncate(time.Second)
					}
					err = capability.ReobserveRunning(context.Background(), observeUntil, authority)
					if (err != nil) != (fault != "observe extended") || capability.state.until != expired || capability.state.acknowledged != start {
						t.Fatal("read-only observation changed start custody", err)
					}
					if _, err := capability.Start(context.Background()); err == nil {
						t.Fatal("fresh observation revived start")
					}
					if fault != "observe extended" {
						journal.fault = ""
						if capability.ReobserveRunning(context.Background(), time.Now().UTC().Add(time.Minute).Truncate(time.Second), journal) == nil {
							t.Fatal("failed observation revived")
						}
					}
				} else if fault == "" || strings.HasPrefix(fault, "recheck ") {
					if err != nil || out.Start != start || out.Running.Creation != old.Creation || out.Running.ProviderStartedAt.Equal(old.ProviderStartedAt) || journal.starts != 1 || journal.running != 1 {
						t.Fatal("running evidence", err)
					}
					checkCtx := context.Background()
					if fault == "recheck owner" {
						journal.fault = "revalidate"
					}
					if fault == "recheck cancel" {
						cancel()
						checkCtx = ctx
					}
					if fault == "recheck expiry" {
						capability.state.until = time.Now().UTC().Add(-time.Second)
					}
					err = capability.RecheckRunning(checkCtx)
					if (err != nil) != (fault != "") {
						t.Fatal("recheck decision", err)
					}
					if fault != "" && capability.RecheckRunning(context.Background()) == nil {
						t.Fatal("failed recheck revived")
					}
				} else if err == nil || out != (ServiceResumedReceipt{}) {
					t.Fatal("failed resume returned proof")
				}
				if out.Schema == "" {
					if capability.ReobserveRunning(context.Background(), time.Now().UTC().Add(time.Minute).Truncate(time.Second), journal) == nil ||
						journal.observations != 0 {
						t.Fatal("unproven running state acquired observation custody")
					}
				}
				if startFail && start != (ServiceResumeReceipt{}) {
					t.Fatal("failed start returned proof")
				}
				if _, err := copy.InspectRunning(context.Background()); err == nil {
					t.Fatal("running replay")
				}
				mu.Lock()
				defer mu.Unlock()
				want := 1
				if preFail {
					want = 0
				}
				if posts != want || connections.Load() != 1 {
					t.Fatal("mutation count or reconnect", posts, connections.Load())
				}
			})
		}
	}
}

func TestServiceResumeRejectsInvalidHistoricalStop(t *testing.T) {
	service := serviceFixture(t)
	for _, mutate := range []func(*ServiceStoppedReceipt){
		func(s *ServiceStoppedReceipt) { s.Schema = "unknown" },
		func(s *ServiceStoppedReceipt) { s.Signal.Schema = "unknown" },
		func(s *ServiceStoppedReceipt) { s.Signal.Intent.Signal = "SIGKILL" },
		func(s *ServiceStoppedReceipt) { s.Signal.Intent.Service = "pbm" },
		func(s *ServiceStoppedReceipt) { s.Signal.Intent.Running.Creation.DaemonID = "foreign" },
		func(s *ServiceStoppedReceipt) { s.Signal.Intent.Running.Creation.ContainerID = "short" },
		func(s *ServiceStoppedReceipt) { s.Signal.Intent.Running.Creation.Warnings = 1 },
		func(s *ServiceStoppedReceipt) { s.Signal.Intent.Running.PID = 0 },
		func(s *ServiceStoppedReceipt) { s.Signal.Intent.DaemonPID = 0 },
		func(s *ServiceStoppedReceipt) { s.ObservedAt = time.Now().UTC().Add(time.Hour) },
		func(s *ServiceStoppedReceipt) { s.ObservedAt = s.Signal.Intent.ExpiresAt },
		func(s *ServiceStoppedReceipt) { s.ProviderFinishedAt = s.Signal.Intent.Running.ProviderStartedAt },
		func(s *ServiceStoppedReceipt) { s.Signal.AcknowledgedAt = s.ObservedAt.Add(time.Second) },
		func(s *ServiceStoppedReceipt) { s.Signal.Intent.Running.ProviderCreatedAt = time.Time{} },
	} {
		s := resumeStopFixture("mongodb", service.name, service.digest)
		mutate(&s)
		if validResumeStop(s, service.name, "mongodb", "fictional-daemon-id", time.Now().UTC()) {
			t.Fatal("invalid historical stop accepted")
		}
	}
}
