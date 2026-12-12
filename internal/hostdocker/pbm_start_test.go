// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

type pbmJournal struct {
	mode                      string
	createIntent, startIntent atomic.Bool
	created                   *ServiceCreationReceipt
	started                   *ServiceStartReceipt
	running                   *ServiceRunningReceipt
}

func (j *pbmJournal) BeforePBMCreate(ctx context.Context, s PBMService, daemon string) error {
	if ctx.Err() != nil || j.mode == "create refusal" || s.SHA256() == "" || daemon != "fictional-daemon-id" || !j.createIntent.CompareAndSwap(false, true) {
		return errEngine
	}
	return nil
}
func (j *pbmJournal) RecordPBMCreated(ctx context.Context, r ServiceCreationReceipt) error {
	if ctx.Err() != nil || !j.createIntent.Load() || j.mode == "create record" {
		return errEngine
	}
	j.created = &r
	return nil
}
func (j *pbmJournal) BeforePBMStart(ctx context.Context, r ServiceCreationReceipt, created time.Time) error {
	if ctx.Err() != nil || j.mode == "start refusal" || j.created == nil || *j.created != r || created.IsZero() || !j.startIntent.CompareAndSwap(false, true) {
		return errEngine
	}
	return nil
}
func (j *pbmJournal) RecordPBMStarted(ctx context.Context, r ServiceStartReceipt) error {
	if ctx.Err() != nil || !j.startIntent.Load() || j.mode == "start record" {
		return errEngine
	}
	j.started = &r
	return nil
}
func (j *pbmJournal) RecordPBMRunning(ctx context.Context, r ServiceRunningReceipt) error {
	if ctx.Err() != nil || j.started == nil || j.mode == "running record" {
		return errEngine
	}
	j.running = &r
	return nil
}

func TestPBMStartupPreservesGuardAndDurableBoundaries(t *testing.T) {
	for _, mode := range []string{"success", "unclean job", "guard refusal", "create refusal", "create record", "warning", "reused ID", "wrong mount", "start refusal", "start record", "running record", "restarted", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			service := pbmServiceFixture(t)
			journal := &pbmJournal{mode: mode}
			baseline := strings.Repeat("b", 64)
			var creates, starts atomic.Int32
			var guardRefuse, pidDrift atomic.Bool
			socket, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/version":
					_, _ = io.WriteString(w, versionResponse)
				case api + "/info":
					_, _ = io.WriteString(w, infoResponse)
				case api + "/containers/json":
					_, _ = fmt.Fprintf(w, `[{"Id":%q,"Names":["/example-mongod"]}]`, baseline)
				case api + "/containers/create":
					creates.Add(1)
					if !journal.createIntent.Load() {
						t.Error("create without durable intent")
					}
					if mode == "disconnect" {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
						return
					}
					w.WriteHeader(http.StatusCreated)
					id := testID
					if mode == "reused ID" {
						id = baseline
					}
					warnings := `[]`
					if mode == "warning" {
						warnings = `["synthetic sensitive warning"]`
					}
					_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":%s}`, id, warnings)
				case api + "/containers/" + testID + "/json":
					v := createdInspection(t, Job{body: service.body, name: service.name})
					v["Path"], v["Image"] = "pbm-agent", host.PBMImageConfigDigest
					if mode == "wrong mount" {
						v["Mounts"].([]any)[0].(map[string]any)["RW"] = true
					}
					if starts.Load() > 0 {
						state := v["State"].(map[string]any)
						state["Status"], state["Running"], state["Pid"], state["StartedAt"] = "running", true, 4242, "2026-01-01T00:00:01Z"
						if pidDrift.Load() {
							state["Pid"] = 4243
						}
						if mode == "restarted" {
							v["RestartCount"] = 1
						}
					}
					if err := json.NewEncoder(w).Encode(v); err != nil {
						t.Error(err)
					}
				case api + "/containers/" + testID + "/start":
					starts.Add(1)
					if !journal.startIntent.Load() {
						t.Error("start without durable intent")
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Error("unexpected provider request", r.Method, r.URL.Path)
					w.WriteHeader(400)
				}
			})
			client, err := openFixture(context.Background(), socket)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			r, _ := jobFixture(t)
			r.Layout = service.request.Layout
			r.ClaimSHA256 = service.request.ClaimSHA256
			r.BundleSHA256 = service.request.BundleSHA256
			r.OperationID = service.request.OperationID
			r.ExpiresAt = service.request.ExpiresAt
			var jobs []Job
			for _, id := range []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"} {
				r.ScriptID = id
				j, err := RenderJob(r, time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				jobs = append(jobs, j)
			}
			// This guard really reads the original backend. Calling it while the
			// backend gate is held would deadlock until the bounded context expires.
			guard := func(ctx context.Context) error {
				if guardRefuse.Load() {
					return errEngine
				}
				_, err := client.get(ctx, api+"/info")
				return err
			}
			g, err := client.BindJobsGuarded(context.Background(), jobs, guard)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			// Model completed jobs only; production completion/cleanup is covered
			// separately and by native acceptance, not by these fixture flags.
			for _, j := range g.state.jobs {
				j.createTried = true
				j.startTried = true
				j.removed = mode != "unclean job"
			}
			guardRefuse.Store(mode == "guard refusal")
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result, err := g.StartPBM(ctx, service, journal)
			if mode == "success" {
				if err != nil || journal.running == nil || result.Receipt().Creation.ContainerID != testID {
					t.Fatal("startup unverified", err)
				}
				if _, err := result.InspectRunning(ctx); err != nil {
					t.Fatal("original process rejected", err)
				}
				pidDrift.Store(true)
				if _, err := result.InspectRunning(ctx); err == nil || !g.state.failed {
					t.Fatal("process drift not fenced")
				}
			} else if err == nil {
				t.Fatal("unsafe startup accepted")
			}
			if mode == "create record" || mode == "warning" || mode == "reused ID" || mode == "start record" || mode == "running record" {
				var evidence *PBMServiceEvidenceError
				if !errors.As(err, &evidence) || evidence.Receipt().ContainerID == "" {
					t.Fatal("authoritative provider identity lost")
				}
			}
			if _, err := g.StartPBM(ctx, service, journal); err == nil {
				t.Fatal("startup replayed")
			}
			wantCreate := int32(1)
			if mode == "unclean job" || mode == "guard refusal" || mode == "create refusal" {
				wantCreate = 0
			}
			wantStart := int32(0)
			if mode == "success" || mode == "start record" || mode == "running record" || mode == "restarted" {
				wantStart = 1
			}
			if creates.Load() != wantCreate || starts.Load() != wantStart {
				t.Fatal("unexpected mutation count", creates.Load(), starts.Load())
			}
		})
	}
}
