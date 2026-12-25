// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func logFrame(channel byte, payload []byte) []byte {
	result := make([]byte, 8+len(payload))
	result[0] = channel
	binary.BigEndian.PutUint32(result[4:8], uint32(len(payload)))
	copy(result[8:], payload)
	return result
}

func TestDockerLogFramingIsBoundedAndDoesNotExposeErrors(t *testing.T) {
	good := append(logFrame(1, []byte("abc")), logFrame(1, []byte("def"))...)
	result, err := decodeJobLogs(good)
	if err != nil || string(result) != "abcdef" {
		t.Fatal("framing not decoded")
	}
	reserved := logFrame(1, []byte("x"))
	reserved[2] = 1
	oversized := logFrame(1, []byte("x"))
	binary.BigEndian.PutUint32(oversized[4:8], ^uint32(0))
	for _, data := range [][]byte{nil, []byte("short"), logFrame(0, []byte("stdin")), logFrame(2, []byte("synthetic-secret")), logFrame(3, []byte("unexpected")), reserved, oversized, logFrame(1, nil), logFrame(1, bytes.Repeat([]byte("x"), stdoutLimit+1)), append(good, 0), bytes.Repeat(logFrame(1, []byte("x")), 129)} {
		if _, err := decodeJobLogs(data); err == nil || strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("unsafe log stream accepted or leaked")
		}
	}
}

type completionJournal struct {
	*startJournal
	completion     *CompletionReceipt
	result         []byte
	failCompletion bool
}

func (j *completionJournal) RecordCompleted(ctx context.Context, r CompletionReceipt, data []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.started == nil || j.completion != nil || j.failCompletion || ctx.Err() != nil || !bytes.Equal(data, j.result) {
		return errors.New("completion refused")
	}
	j.completion = &r
	return nil
}

func completionFixture(t *testing.T, mode string) (StartedJob, *completionJournal, *atomic.Int32) {
	t.Helper()
	result := []byte(`{"schema":"HostScriptResultV1","script":"mdb-pbm-init","ok":true,"mutationAttempted":true,"outcome":"verified"}` + "\n")
	journal := &completionJournal{startJournal: &startJournal{creationJournal: &creationJournal{}}, result: result, failCompletion: mode == "receipt"}
	var job Job
	started := false
	logsRead := false
	starts := &atomic.Int32{}
	inspections := 0
	c, rendered, _ := creationFixture(t, "success", journal.creationJournal, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case api + "/containers/json":
			_, _ = w.Write([]byte("[]"))
		case api + "/containers/" + testID + "/start":
			starts.Add(1)
			started = true
			w.Header().Del("Content-Type")
			w.WriteHeader(204)
		case api + "/containers/" + testID + "/json":
			fixture := createdInspection(t, job)
			if started {
				inspections++
				state := fixture["State"].(map[string]any)
				state["StartedAt"] = "2026-01-01T00:00:01Z"
				if mode == "running" || (mode == "poll" && inspections == 1) {
					state["Status"] = "running"
					state["Running"] = true
					state["Pid"] = 1234
				} else {
					state["Status"] = "exited"
					state["FinishedAt"] = "2026-01-01T00:00:02Z"
				}
				if mode == "restart" {
					state["StartedAt"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
					state["FinishedAt"] = time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
				}
				if logsRead && mode == "changed" {
					state["ExitCode"] = 1
				}
			}
			_ = json.NewEncoder(w).Encode(fixture)
		case api + "/containers/" + testID + "/logs":
			if r.URL.RawQuery != "follow=false&stderr=true&stdout=true&tail=all&timestamps=false" {
				t.Error("unbounded or altered log request")
			}
			logsRead = true
			w.Header().Set("Content-Type", "application/vnd.docker.multiplexed-stream")
			data := logFrame(1, result)
			switch mode {
			case "stderr":
				data = logFrame(2, []byte("synthetic-secret"))
			case "truncated":
				data = data[:len(data)-1]
			case "too large":
				data = bytes.Repeat([]byte("x"), logResponseLimit+1)
			}
			_, _ = w.Write(data)
		default:
			t.Errorf("unexpected completion endpoint %s", r.URL.Path)
			w.WriteHeader(400)
		}
	})
	job = rendered
	var created CreatedJob
	var err error
	if mode == "gateway" {
		var gateway *JobGateway
		gateway, err = c.BindJobsGuarded(context.Background(), []Job{job}, func(context.Context) error { return nil })
		if err == nil {
			created, err = gateway.CreateJob(context.Background(), job, journal)
		}
	} else {
		created, err = CreateJob(context.Background(), c, job, journal)
	}
	if err != nil {
		t.Fatal(err)
	}
	handle, err := created.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return handle, journal, starts
}

func TestCollectPollsExistingJobAndRecordsExitWithoutRelease(t *testing.T) {
	started, journal, starts := completionFixture(t, "poll")
	completed, err := started.Collect(context.Background(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r := completed.Receipt()
	if journal.completion == nil || r.ContainerID != testID || r.ExitCode != 0 || r.ProviderQuiescenceVerified || r.ProcessFinishedAt.IsZero() || r.ProviderCreatedAt.IsZero() {
		t.Fatal("incorrect terminal observation")
	}
	if _, err := started.Collect(context.Background(), time.Second); err == nil {
		t.Fatal("completion recorded twice")
	}
	if starts.Load() != 1 {
		t.Fatal("polling restarted container")
	}
}

func TestCollectionFailuresKeepOutstandingOperation(t *testing.T) {
	for _, mode := range []string{"running", "restart", "stderr", "truncated", "too large", "changed", "receipt"} {
		t.Run(mode, func(t *testing.T) {
			started, journal, starts := completionFixture(t, mode)
			_, err := started.Collect(context.Background(), 100*time.Millisecond)
			if err == nil || strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("unsafe completion accepted or leaked")
			}
			if journal.completion != nil || starts.Load() != 1 {
				t.Fatal("failure released or restarted job")
			}
			if mode != "running" {
				if _, err := started.Collect(context.Background(), time.Second); err == nil {
					t.Fatal("ambiguous completion retried")
				}
			}
		})
	}
}

func TestCanceledCollectionDoesNotRestartOrInventExit(t *testing.T) {
	started, journal, starts := completionFixture(t, "running")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := started.Collect(ctx, time.Second); err == nil {
		t.Fatal("canceled observation accepted")
	}
	if journal.completion != nil || starts.Load() != 1 {
		t.Fatal("cancellation restarted or completed job")
	}
}
