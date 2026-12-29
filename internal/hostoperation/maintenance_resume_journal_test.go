// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func resumeJournalFixture(t *testing.T) (*os.Root, *maintenanceResumeJournal) {
	t.Helper()
	s, root, _, seal := stoppedSealFixture(t)
	file, err := s.writeMaintenanceStageFile(maintenanceStopSealName, seal)
	if err != nil {
		t.Fatal(err)
	}
	s.stopSealFile = file
	j, err := createMaintenanceResumeJournal(root, s.intent.OperationID, nextBootID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	return root, j
}

func TestMaintenanceResumeJournalKeepsOrderedCreateOnlyChain(t *testing.T) {
	root, j := resumeJournalFixture(t)
	previous := ""
	for index, step := range maintenanceResumeSteps {
		if err := j.append(context.Background(), step, struct{ Schema string }{"FixturePayload"}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		var record maintenanceResumeRecord
		if !decodeAutomationRecord(j.records[index].data, &record) ||
			record.PreviousSHA256 != previous || record.Step != step || record.BootID != nextBootID {
			t.Fatal("unbound journal stage")
		}
		previous = maintenanceDigest(j.records[index].data)
	}
	if j.revalidate() != nil || noMaintenanceFence(root) {
		t.Fatal("recording alone cleared fence")
	}
	if _, err := createMaintenanceResumeJournal(root, j.operation, nextBootID); err == nil {
		t.Fatal("existing journal adopted")
	}
	if j.append(context.Background(), "complete", struct{}{}, time.Now().UTC()) == nil || !j.failed {
		t.Fatal("completion retried")
	}
}

func TestMaintenanceResumeJournalFailureCannotRetry(t *testing.T) {
	for _, fault := range []string{"wrong order", "null payload", "canceled", "nil context", "future", "clock reversal"} {
		t.Run(fault, func(t *testing.T) {
			root, j := resumeJournalFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at, step := time.Now().UTC(), "intent"
			var payload any = struct{}{}
			before := 0
			switch fault {
			case "wrong order":
				step = "engine-completed"
			case "null payload":
				payload = nil
			case "canceled":
				cancel()
			case "nil context":
				ctx = nil
			case "future":
				at = at.Add(time.Hour)
			case "clock reversal":
				if j.append(ctx, step, payload, at) != nil {
					t.Fatal("initial record")
				}
				before, step, at = 1, "engine-completed", at.Add(-time.Second)
			}
			if j.append(ctx, step, payload, at) == nil || !j.failed || len(j.records) != before ||
				j.append(context.Background(), step, struct{}{}, time.Now().UTC()) == nil || noMaintenanceFence(root) {
				t.Fatal("refusal wrote, retried or cleared fence", fault)
			}
		})
	}
}

func TestMaintenanceResumeJournalPinsEveryVisibleRecord(t *testing.T) {
	for _, fault := range []string{"missing", "replacement", "content", "extra", "mode", "directory replacement"} {
		t.Run(fault, func(t *testing.T) {
			root, j := resumeJournalFixture(t)
			if j.append(context.Background(), "intent", struct{}{}, time.Now().UTC()) != nil {
				t.Fatal("intent")
			}
			name := resumeStepName(0)
			var err error
			switch fault {
			case "missing":
				err = j.child.Remove(name)
			case "replacement":
				err = j.child.Rename(name, "saved")
				if err == nil {
					err = j.child.WriteFile(name, j.records[0].data, 0600)
				}
				if err == nil {
					err = j.child.Remove("saved")
				}
			case "content":
				var r maintenanceResumeRecord
				_ = json.Unmarshal(j.records[0].data, &r)
				r.BootID = priorBootID
				raw, _ := json.Marshal(r)
				err = j.child.WriteFile(name, raw, 0600)
			case "extra":
				err = j.child.WriteFile("unknown.json", []byte("{}"), 0600)
			case "mode":
				err = j.child.Chmod(name, 0644)
			case "directory replacement":
				err = root.Rename(maintenanceResumeDirectory, "resume.saved")
				if err == nil {
					err = root.Mkdir(maintenanceResumeDirectory, 0700)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if j.revalidate() == nil || j.append(context.Background(), "engine-completed", struct{}{}, time.Now().UTC()) == nil || noMaintenanceFence(root) {
				t.Fatal("changed journal admitted or fence cleared", fault)
			}
		})
	}
}

func TestMaintenanceResumeEngineCannotBypassNativeFence(t *testing.T) {
	root, journal, files, authorization := bootJournalFixture(t)
	if root.Mkdir(maintenanceDirectory, 0700) != nil ||
		root.WriteFile(maintenanceDirectory+"/"+maintenanceIntentName, []byte("{}"), 0600) != nil {
		t.Fatal("create fence")
	}
	if journal.effectFence(context.Background()) ||
		journal.record(context.Background(), bootStep{Step: "load-intent", Manager: ":1.42", ObservedAt: time.Now().UTC()}) == nil {
		t.Fatal("normal boot bypassed maintenance")
	}
	if _, err := newBootJournal(context.Background(), journal.gate, root, nextBootID, authorization, files); err == nil {
		t.Fatal("normal constructor bypassed maintenance")
	}
	s := &maintenanceResumeSession{root: root, gate: journal.gate, bootID: journal.id,
		bootJournal: journal, engineAttempted: true, expected: maintenanceResumeInputs{engine: files}}
	journal.resume = s
	a := &bootStartup{root: root, gate: journal.gate, files: files, journal: journal, resume: s}
	if journal.effectFence(context.Background()) || a.BeforeLoad(context.Background(), files.SHA256(), ":1.42") == nil {
		t.Fatal("unadmitted resume bypassed native custody")
	}
	if s.beginJournal(context.Background()) == nil {
		t.Fatal("unadmitted session created resume intent")
	}
	if got, err := s.startEngine(context.Background()); err == nil || got.Schema != "" || !s.failed {
		t.Fatal("unadmitted session started engine")
	}
	if _, err := root.Lstat(maintenanceResumeDirectory); !os.IsNotExist(err) {
		t.Fatal("refused session created resume journal")
	}
}
