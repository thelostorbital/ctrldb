// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type drCatchUpFake struct {
	now        time.Time
	job        map[string]any
	operations map[string][]map[string]any // successive observations
	runs       int
	runReply   []byte
	runErr     error
	reads      []string
}

func (f *drCatchUpFake) ops() maintenanceDRCatchUpOps {
	return maintenanceDRCatchUpOps{
		now:  func() time.Time { return f.now },
		wait: func(d time.Duration) error { f.now = f.now.Add(d); return nil },
		read: func(t drTransferReadTarget) (json.RawMessage, error) {
			f.reads = append(f.reads, t.Kind+":"+t.Name)
			switch t.Kind {
			case "job":
				return json.Marshal(f.job)
			case "operation":
				seen := f.operations[t.Name]
				if len(seen) == 0 {
					return nil, errors.New("unknown operation")
				}
				current := seen[0]
				if len(seen) > 1 {
					f.operations[t.Name] = seen[1:]
				}
				return json.Marshal(current)
			}
			return nil, errors.New("unexpected read")
		},
		run: func(job string) ([]byte, error) {
			f.runs++
			return f.runReply, f.runErr
		},
	}
}

func drCatchUpOperation(name, job string, done bool, status string) map[string]any {
	return map[string]any{"name": name, "done": done, "metadata": map[string]any{"status": status, "transferJobName": job, "counters": map[string]any{}}}
}

// Live attempt 163 (17 Dec 2026): the hourly DR copy could not hold the chunk
// written at the restart's PITR pause. The catch-up runs the recorded job once,
// waits for a scheduled run already in progress, and accepts only its own
// successful run.
func TestMaintenanceDRCatchUpRunsTheJobOnceAndFollowsItsRun(t *testing.T) {
	const job = "transferJobs/ctrldb-disposable-7c3e91a2-r163-dr-44699dadcdbe"
	const latest, started = "transferOperations/transferJobs-scheduled-1", "transferOperations/transferJobs-catch-up-1"
	fixture := func() *drCatchUpFake {
		return &drCatchUpFake{now: time.Date(2026, 12, 17, 14, 11, 40, 0, time.UTC),
			job: map[string]any{"name": job, "status": "ENABLED"},
			operations: map[string][]map[string]any{
				started: {drCatchUpOperation(started, job, false, "IN_PROGRESS"), drCatchUpOperation(started, job, true, "SUCCESS")},
			},
			runReply: []byte(`{"name":"` + started + `"}`)}
	}
	for name, c := range map[string]struct {
		edit func(*drCatchUpFake)
		ok   bool
		runs int
		step string
	}{
		"idle job": {func(*drCatchUpFake) {}, true, 1, ""},
		"scheduled run finishes": {func(f *drCatchUpFake) {
			f.job["latestOperationName"] = latest
			f.operations[latest] = []map[string]any{drCatchUpOperation(latest, job, false, "IN_PROGRESS"), drCatchUpOperation(latest, job, true, "SUCCESS")}
		}, true, 1, ""},
		"earlier failed run": {func(f *drCatchUpFake) {
			f.job["latestOperationName"] = latest
			f.operations[latest] = []map[string]any{drCatchUpOperation(latest, job, true, "FAILED")}
		}, true, 1, ""},
		"scheduled run never ends": {func(f *drCatchUpFake) {
			f.job["latestOperationName"] = latest
			f.operations[latest] = []map[string]any{drCatchUpOperation(latest, job, false, "IN_PROGRESS")}
		}, false, 0, "step 4"},
		"disabled job": {func(f *drCatchUpFake) { f.job["status"] = "DISABLED" }, false, 0, "step 2"},
		"other job":    {func(f *drCatchUpFake) { f.job["name"] = "transferJobs/ctrldb-other" }, false, 0, "step 2"},
		"run refused":  {func(f *drCatchUpFake) { f.runErr = errors.New("synthetic refusal") }, false, 1, "step 6"},
		"run reuses latest": {func(f *drCatchUpFake) {
			f.job["latestOperationName"] = started
			f.operations[started] = []map[string]any{drCatchUpOperation(started, job, true, "SUCCESS")}
		}, false, 1, "step 6"},
		"run never finishes": {func(f *drCatchUpFake) {
			f.operations[started] = []map[string]any{drCatchUpOperation(started, job, false, "IN_PROGRESS")}
		}, false, 1, "step 7"},
		"run of another job": {func(f *drCatchUpFake) {
			f.operations[started] = []map[string]any{drCatchUpOperation(started, "transferJobs/ctrldb-other", true, "SUCCESS")}
		}, false, 1, "step 7"},
		"run failed": {func(f *drCatchUpFake) {
			f.operations[started] = []map[string]any{drCatchUpOperation(started, job, true, "FAILED")}
		}, false, 1, "step 8"},
		"run lost objects": {func(f *drCatchUpFake) {
			op := drCatchUpOperation(started, job, true, "SUCCESS")
			op["metadata"].(map[string]any)["counters"] = map[string]any{"objectsFromSourceFailed": "1"}
			f.operations[started] = []map[string]any{op}
		}, false, 1, "step 8"},
	} {
		t.Run(name, func(t *testing.T) {
			f := fixture()
			c.edit(f)
			began := f.now
			operation, err := catchUpMaintenanceDRCopy(f.ops(), job, f.now.Add(maintenanceDRCatchUpWait))
			if f.runs != c.runs || f.now.Sub(began) > maintenanceDRCatchUpWait {
				t.Fatal("runs or wait", f.runs, f.now.Sub(began))
			}
			if c.ok {
				if err != nil || operation != started {
					t.Fatal(operation, err, f.reads)
				}
				return
			}
			if !errors.Is(err, errMaintenanceDRCatchUp) || operation != "" || !strings.HasSuffix(err.Error(), "(refused at DR catch-up "+c.step+")") {
				t.Fatal(operation, err)
			}
		})
	}
}

func TestDRTransferRunTargetIsClosed(t *testing.T) {
	body, _ := json.Marshal(map[string]string{"projectId": "example-project"})
	valid := drTransferWriteTarget{Account: "operator@example.com", Project: "example-project", Kind: "run", Name: "transferJobs/ctrldb-example-dr", RequestID: "00000000-0000-4000-8000-000000000000", Body: body}
	if !valid.valid() {
		t.Fatal("reviewed run refused")
	}
	for name, edit := range map[string]func(*drTransferWriteTarget){
		"foreign job":     func(t *drTransferWriteTarget) { t.Name = "transferJobs/other" },
		"other project":   func(t *drTransferWriteTarget) { t.Body = []byte(`{"projectId":"other-project"}`) },
		"extra field":     func(t *drTransferWriteTarget) { t.Body = []byte(`{"projectId":"example-project","x":1}`) },
		"missing project": func(t *drTransferWriteTarget) { t.Body = []byte(`{}`) },
	} {
		target := valid
		edit(&target)
		if target.valid() {
			t.Fatal(name, "admitted")
		}
	}
}
