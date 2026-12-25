// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

type cleanupJournal struct {
	*completionJournal
	before  bool
	cleaned *CleanupReceipt
	mode    string
}

func (j *cleanupJournal) BeforeCleanup(ctx context.Context, r CompletionReceipt) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if ctx.Err() != nil || j.before || j.completion == nil || *j.completion != r || j.mode == "authority" {
		return errors.New("cleanup refused")
	}
	j.before = true
	return nil
}
func (j *cleanupJournal) RecordCleaned(ctx context.Context, r CleanupReceipt) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if ctx.Err() != nil || !j.before || j.cleaned != nil || j.mode == "record" {
		return errors.New("cleanup receipt refused")
	}
	j.cleaned = &r
	return nil
}

func cleanupFixture(t *testing.T, mode string) (*JobGateway, CompletedJob, *cleanupJournal, *atomic.Int32) {
	t.Helper()
	output := []byte(`{"schema":"HostScriptResultV1","script":"mdb-pbm-init","ok":true,"mutationAttempted":true,"outcome":"verified"}` + "\n")
	journal := &cleanupJournal{completionJournal: &completionJournal{startJournal: &startJournal{creationJournal: &creationJournal{}}, result: output}, mode: mode}
	var job Job
	var started, deleted bool
	var cleanupPhase atomic.Bool
	deletes := new(atomic.Int32)
	c, rendered, _ := creationFixture(t, "success", journal.creationJournal, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case api + "/containers/json":
			journal.mu.Lock()
			exists := journal.receipt != nil
			journal.mu.Unlock()
			if cleanupPhase.Load() && mode == "collision" {
				_, _ = fmt.Fprintf(w, `[{"Id":%q,"Names":[%q]}]`, testID, "/"+testID)
				return
			}
			if exists && (!deleted || mode == "inventory remains") && (!cleanupPhase.Load() || mode != "missing") {
				_, _ = fmt.Fprintf(w, `[{"Id":%q,"Names":[%q]}]`, testID, "/"+job.Name())
			} else {
				_, _ = w.Write([]byte("[]"))
			}
		case api + "/containers/" + testID + "/start":
			started = true
			w.WriteHeader(204)
		case api + "/containers/" + testID + "/logs":
			w.Header().Set("Content-Type", "application/vnd.docker.multiplexed-stream")
			_, _ = w.Write(logFrame(1, output))
		case api + "/containers/" + testID + "/json":
			if deleted && mode != "lookup remains" {
				w.WriteHeader(404)
				_, _ = w.Write([]byte(`{"message":"absent"}`))
				return
			}
			f := createdInspection(t, job)
			if started {
				s := f["State"].(map[string]any)
				s["Status"] = "exited"
				s["StartedAt"] = "2026-01-01T00:00:01Z"
				s["FinishedAt"] = "2026-01-01T00:00:02Z"
			}
			if cleanupPhase.Load() {
				switch mode {
				case "restarted":
					f["State"].(map[string]any)["StartedAt"] = "2026-01-01T00:00:02Z"
				case "mount":
					f["Mounts"].([]any)[0].(map[string]any)["Source"] = "/foreign"
				case "running":
					s := f["State"].(map[string]any)
					s["Status"] = "running"
					s["Running"] = true
					s["Pid"] = 1234
				}
			}
			_ = json.NewEncoder(w).Encode(f)
		case api + "/containers/" + testID:
			if r.Method != http.MethodDelete || r.URL.RawQuery != "force=false&v=false" {
				t.Error("unsafe deletion request")
			}
			journal.mu.Lock()
			authorized := journal.before
			journal.mu.Unlock()
			if !authorized {
				t.Error("deletion before authorization")
			}
			deletes.Add(1)
			if mode == "conflict" {
				w.WriteHeader(409)
				_, _ = w.Write([]byte(`{"message":"conflict"}`))
				return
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
			deleted = true
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected endpoint: %s", r.URL.Path)
			w.WriteHeader(400)
		}
	})
	job = rendered
	g, err := c.BindJobsGuarded(context.Background(), []Job{job}, func(context.Context) error {
		if cleanupPhase.Load() && mode == "guard" {
			return errors.New("lost ownership")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := g.CreateJob(context.Background(), job, journal)
	if err != nil {
		t.Fatal(err)
	}
	running, err := created.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	completed, err := running.Collect(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cleanupPhase.Store(true)
	return g, completed, journal, deletes
}

func TestCleanupOriginalCompletedJobAndRefuseAmbiguity(t *testing.T) {
	for _, mode := range []string{"success", "collision", "missing", "mount", "running", "restarted", "authority", "guard", "conflict", "disconnect", "inventory remains", "lookup remains", "record", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			g, job, journal, deletes := cleanupFixture(t, mode)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			receipt, err := g.CleanupCompleted(ctx, job)
			if (err == nil) != (mode == "success") {
				t.Fatalf("unexpected cleanup outcome: %v", err)
			}
			if mode == "success" && (!receipt.ContainerAbsent || journal.cleaned == nil || receipt.Completion.ProviderQuiescenceVerified) {
				t.Fatal("incorrect cleanup evidence")
			}
			mutation := mode == "success" || mode == "conflict" || mode == "disconnect" || mode == "inventory remains" || mode == "lookup remains" || mode == "record"
			want := int32(0)
			if mutation {
				want = 1
			}
			if deletes.Load() != want {
				t.Fatal("unexpected deletion count")
			}
			if mode != "success" && journal.cleaned != nil {
				t.Fatal("failure recorded as clean")
			}
			copy := *g
			if _, err := copy.CleanupCompleted(context.Background(), job); err == nil || deletes.Load() != want {
				t.Fatal("cleanup replayed")
			}
		})
	}
}

func TestCleanupRequiresOriginalGatewayCapability(t *testing.T) {
	g, job, _, deletes := cleanupFixture(t, "success")
	if _, err := g.CleanupCompleted(context.Background(), CompletedJob{}); err == nil {
		t.Fatal("zero completion accepted")
	}
	other := &JobGateway{state: &gatewayState{backend: g.state.backend, beforeForward: func(context.Context) error { return nil }}}
	if _, err := other.CleanupCompleted(context.Background(), job); err == nil {
		t.Fatal("foreign gateway accepted")
	}
	if deletes.Load() != 0 {
		t.Fatal("foreign authority mutated")
	}
	if _, err := g.CleanupCompleted(context.Background(), job); err != nil {
		t.Fatal(err)
	}
}
