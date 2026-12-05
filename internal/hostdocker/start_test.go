// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func createdInspection(t *testing.T, j Job) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(j.JSON(), &body); err != nil {
		t.Fatal(err)
	}
	h := body["HostConfig"].(map[string]any)
	delete(body, "HostConfig")
	for _, key := range []string{"Binds", "VolumesFrom", "CapAdd", "Devices", "DeviceRequests", "DeviceCgroupRules", "PortBindings", "Links", "ExtraHosts", "Dns", "DnsOptions", "DnsSearch", "GroupAdd", "Sysctls", "StorageOpt"} {
		h[key] = nil
	}
	mounts := []any{}
	for _, item := range h["Mounts"].([]any) {
		m := item.(map[string]any)
		mounts = append(mounts, map[string]any{"Type": "bind", "Source": m["Source"], "Destination": m["Target"], "RW": false, "Propagation": "rprivate", "Mode": ""})
	}
	return map[string]any{"Id": testID, "Name": "/" + j.Name(), "Image": host.MongoImageConfigDigest, "Platform": "linux", "RestartCount": 0, "Created": "2026-01-01T00:00:00Z", "ExecIDs": nil,
		"Path": "/usr/bin/mongosh", "Args": body["Cmd"], "Config": body, "HostConfig": h, "Mounts": mounts,
		"State": map[string]any{"Status": "created", "Running": false, "Paused": false, "Restarting": false, "Dead": false, "OOMKilled": false, "Pid": 0, "ExitCode": 0, "Error": "", "StartedAt": "0001-01-01T00:00:00Z", "FinishedAt": "0001-01-01T00:00:00Z"}}
}

func TestCreatedJobConfigurationRejectsDrift(t *testing.T) {
	r, now := jobFixture(t)
	job, err := RenderJob(r, now)
	if err != nil {
		t.Fatal(err)
	}
	receipt := CreationReceipt{ContainerID: testID, DaemonID: "fictional-daemon-id"}
	cases := map[string]func(map[string]any){
		"image":       func(o map[string]any) { o["Image"] = "sha256:" + strings.Repeat("a", 64) },
		"path":        func(o map[string]any) { o["Path"] = "/bin/sh" },
		"args":        func(o map[string]any) { o["Args"] = []string{"--eval", "unsafe"} },
		"name":        func(o map[string]any) { o["Name"] = "/foreign" },
		"restarted":   func(o map[string]any) { o["RestartCount"] = 1 },
		"already ran": func(o map[string]any) { o["State"].(map[string]any)["StartedAt"] = "2026-01-01T00:00:01Z" },
		"privileged":  func(o map[string]any) { o["HostConfig"].(map[string]any)["Privileged"] = true },
		"capability":  func(o map[string]any) { o["HostConfig"].(map[string]any)["CapAdd"] = []string{"SYS_ADMIN"} },
		"restart": func(o map[string]any) {
			o["HostConfig"].(map[string]any)["RestartPolicy"].(map[string]any)["Name"] = "always"
		},
		"network": func(o map[string]any) { o["HostConfig"].(map[string]any)["NetworkMode"] = "bridge" },
		"user":    func(o map[string]any) { o["Config"].(map[string]any)["User"] = "0" },
		"environment": func(o map[string]any) {
			c := o["Config"].(map[string]any)
			c["Env"] = append(c["Env"].([]any), "MDB_ROOT_PASSWORD=synthetic-secret")
		},
		"duplicate env": func(o map[string]any) {
			c := o["Config"].(map[string]any)
			c["Env"] = append(c["Env"].([]any), "HOME=/tmp")
		},
		"mount source":   func(o map[string]any) { o["Mounts"].([]any)[0].(map[string]any)["Source"] = "/foreign" },
		"writable mount": func(o map[string]any) { o["Mounts"].([]any)[0].(map[string]any)["RW"] = true },
		"implicit volume": func(o map[string]any) {
			o["Mounts"] = append(o["Mounts"].([]any), map[string]any{"Type": "volume", "Source": "/volume", "Destination": "/extra", "RW": true, "Propagation": ""})
		},
		"duplicate mount": func(o map[string]any) { o["Mounts"] = append(o["Mounts"].([]any), o["Mounts"].([]any)[0]) },
		"missing bind":    func(o map[string]any) { o["Mounts"] = o["Mounts"].([]any)[1:] },
	}
	good, err := json.Marshal(createdInspection(t, job))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCreated(good, job, receipt); err != nil {
		t.Fatal("valid fixed configuration refused:", err)
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := createdInspection(t, job)
			change(fixture)
			raw, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyCreated(raw, job, receipt); err == nil {
				t.Fatal("drift accepted")
			}
		})
	}
}

type startJournal struct {
	*creationJournal
	startIntent           bool
	started               *StartReceipt
	failStart, failRecord bool
}

func (j *startJournal) BeforeStart(ctx context.Context, r CreationReceipt, createdAt time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if createdAt.IsZero() || j.startIntent || j.failStart || ctx.Err() != nil || j.receipt == nil || *j.receipt != r {
		return errors.New("start refused")
	}
	j.startIntent = true
	return nil
}
func (j *startJournal) RecordStarted(ctx context.Context, r StartReceipt) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.startIntent || j.started != nil || j.failRecord || ctx.Err() != nil {
		return errors.New("receipt refused")
	}
	j.started = &r
	return nil
}

func startFixture(t *testing.T, mode string) (CreatedJob, *startJournal, *atomic.Int32) {
	t.Helper()
	journal := &startJournal{creationJournal: &creationJournal{}, failStart: mode == "intent", failRecord: mode == "receipt"}
	starts := &atomic.Int32{}
	var job Job
	c, rendered, _ := creationFixture(t, "success", journal.creationJournal, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case api + "/containers/" + testID + "/json":
			if r.Method != http.MethodGet {
				t.Error("inspection mutated")
			}
			fixture := createdInspection(t, job)
			if mode == "drift" {
				fixture["Image"] = "sha256:" + strings.Repeat("b", 64)
			}
			_ = json.NewEncoder(w).Encode(fixture)
		case api + "/containers/" + testID + "/start":
			starts.Add(1)
			journal.mu.Lock()
			ready := journal.startIntent
			journal.mu.Unlock()
			if !ready || r.Method != http.MethodPost || r.URL.RawQuery != "" {
				t.Error("start before intent or with unexpected request")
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
			if mode == "already started" {
				w.WriteHeader(304)
				return
			}
			w.Header().Del("Content-Type")
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected execution endpoint %s", r.URL.Path)
			w.WriteHeader(400)
		}
	})
	job = rendered
	created, err := CreateJob(context.Background(), c, job, journal)
	if err != nil {
		t.Fatal(err)
	}
	return created, journal, starts
}

func TestCopiedCreatedJobsStartExactlyOnce(t *testing.T) {
	created, journal, starts := startFixture(t, "success")
	copied := created
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for _, job := range []CreatedJob{created, copied} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started, err := job.Start(context.Background())
			if err == nil {
				accepted.Add(1)
				r := started.Receipt()
				if !r.ProviderAcknowledged || r.ProviderQuiescenceVerified || r.ContainerID != testID {
					t.Error("invalid start acknowledgment")
				}
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 || starts.Load() != 1 || journal.started == nil {
		t.Fatal("start repeated or not recorded")
	}
}

func TestStartFailuresNeverRetry(t *testing.T) {
	for _, mode := range []string{"drift", "intent", "disconnect", "already started", "receipt"} {
		t.Run(mode, func(t *testing.T) {
			created, _, starts := startFixture(t, mode)
			_, err := created.Start(context.Background())
			if err == nil {
				t.Fatal("unsafe start accepted")
			}
			var evidence *StartEvidenceError
			if errors.As(err, &evidence) != (mode == "receipt") {
				t.Fatal("lost acknowledged start evidence")
			}
			if _, err := created.Start(context.Background()); err == nil {
				t.Fatal("failed start retried")
			}
			expected := int32(1)
			if mode == "drift" || mode == "intent" {
				expected = 0
			}
			if starts.Load() != expected {
				t.Fatal("unexpected start mutation count")
			}
		})
	}
}
