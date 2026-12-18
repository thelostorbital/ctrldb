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

func resumeRefreshFixture(t *testing.T) (*maintenanceResumeJournal, ParsedMaintenanceRequest, time.Time) {
	t.Helper()
	old, root, _, _, request, at := resumeHistoryFixture(t, "restart")
	j, err := createMaintenanceResumeJournal(root, request.review.OperationID, nextBootID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	raw, _ := json.Marshal(request.request)
	intent := maintenanceResumeIntent{"HostMaintenanceResumeIntentV1", maintenanceDigest(old.stopSealFile.data),
		old.intent.AuthorizationSHA256, old.engineFiles.SHA256(), request.SHA256(), raw}
	if j.append(context.Background(), "intent", intent, at) != nil {
		t.Fatal("initial intent")
	}
	return j, request, at
}

func nextResumeRefresh(t *testing.T, previous ParsedMaintenanceRequest, issued time.Time) ParsedMaintenanceRequest {
	t.Helper()
	wire := previous.request
	wire.IssuedAt, wire.ValidUntil = issued, previous.request.ValidUntil.Add(issued.Sub(previous.request.IssuedAt))
	next, err := ParseMaintenanceRequest(marshalMaintenance(t, wire), issued)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func TestMaintenanceResumeRefreshPinsBoundedContinuousRequestChain(t *testing.T) {
	j, original, at := resumeRefreshFixture(t)
	previous := original
	for index := range 64 {
		issued := at.Add(time.Duration(index+1) * time.Second)
		next := nextResumeRefresh(t, previous, issued)
		if j.recordRefresh(context.Background(), previous, next, issued.Add(time.Millisecond)) != nil {
			t.Fatal("continuous refresh", index)
		}
		previous = next
	}
	requests, err := j.requests()
	if err != nil || len(requests) != 65 || requests[64].SHA256() != previous.SHA256() ||
		!j.hasRequest(original.SHA256()) || !j.hasRequest(previous.SHA256()) ||
		j.hasRequest("foreign") || noMaintenanceFence(j.root) {
		t.Fatal("request history lost or fence cleared", err)
	}
	next := nextResumeRefresh(t, previous, previous.request.IssuedAt.Add(time.Second))
	if j.recordRefresh(context.Background(), previous, next, next.request.IssuedAt.Add(time.Millisecond)) == nil ||
		!j.failed || len(j.refreshes) != 64 {
		t.Fatal("refresh bound bypassed")
	}
}

func TestMaintenanceResumeRefreshRejectsGapReplayAndUnboundStages(t *testing.T) {
	for _, fault := range []string{"expired previous", "replayed request", "nil context", "canceled", "future", "closed journal", "missing intent"} {
		t.Run(fault, func(t *testing.T) {
			j, previous, at := resumeRefreshFixture(t)
			next := nextResumeRefresh(t, previous, at.Add(time.Second))
			recorded := at.Add(2 * time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "expired previous":
				next = nextResumeRefresh(t, previous, previous.request.ValidUntil.Add(time.Second))
				recorded = next.request.IssuedAt
			case "replayed request":
				next = previous
			case "nil context":
				ctx = nil
			case "canceled":
				cancel()
			case "future":
				recorded = time.Now().UTC().Add(time.Hour)
			case "closed journal":
				j.close()
			case "missing intent":
				if j.child.Remove(resumeStepName(0)) != nil {
					t.Fatal("remove")
				}
			}
			if j.recordRefresh(ctx, previous, next, recorded) == nil || !j.failed || len(j.refreshes) != 0 ||
				noMaintenanceFence(j.root) {
				t.Fatal("invalid refresh recorded or released fence")
			}
		})
	}
}

func TestMaintenanceResumeRefreshKeepsStageOrderAndPinsFiles(t *testing.T) {
	for _, fault := range []string{"none", "removed", "replacement", "modified", "mode", "unknown", "backdated stage"} {
		t.Run(fault, func(t *testing.T) {
			j, previous, at := resumeRefreshFixture(t)
			next := nextResumeRefresh(t, previous, at.Add(time.Second))
			if j.recordRefresh(context.Background(), previous, next, at.Add(2*time.Second)) != nil {
				t.Fatal("refresh")
			}
			name := resumeRefreshName(0)
			var err error
			switch fault {
			case "removed":
				err = j.child.Remove(name)
			case "replacement":
				err = j.child.Rename(name, "saved")
				if err == nil {
					err = j.child.WriteFile(name, j.refreshes[0].data, 0600)
				}
				if err == nil {
					err = j.child.Remove("saved")
				}
			case "modified":
				err = j.child.WriteFile(name, []byte("{}"), 0600)
			case "mode":
				err = j.child.Chmod(name, 0644)
			case "unknown":
				err = j.child.WriteFile("request-refresh.999.json", []byte("{}"), 0600)
			case "backdated stage":
				if j.append(context.Background(), "engine-completed", struct{}{}, at.Add(time.Second)) == nil {
					t.Fatal("stage predates refresh")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "none" {
				if j.append(context.Background(), "engine-completed", struct{}{}, at.Add(3*time.Second)) != nil ||
					j.revalidate() != nil {
					t.Fatal("ordered stage after refresh refused")
				}
			} else if j.revalidate() == nil {
				t.Fatal("changed refresh journal accepted")
			}
		})
	}
}

func TestMaintenanceResumeRefreshSemanticReplayRejectsForeignLinks(t *testing.T) {
	for _, fault := range []string{"operation", "boot", "previous hash", "previous request", "stage", "request hash", "request bytes", "time"} {
		t.Run(fault, func(t *testing.T) {
			j, previous, at := resumeRefreshFixture(t)
			next := nextResumeRefresh(t, previous, at.Add(time.Second))
			if j.recordRefresh(context.Background(), previous, next, at.Add(2*time.Second)) != nil {
				t.Fatal("refresh")
			}
			var r maintenanceResumeRefresh
			if !decodeAutomationRecord(j.refreshes[0].data, &r) {
				t.Fatal("record")
			}
			switch fault {
			case "operation":
				r.OperationID = "foreign"
			case "boot":
				r.BootID = priorBootID
			case "previous hash":
				r.PreviousSHA256 = "foreign"
			case "previous request":
				r.PreviousRequestSHA256 = "foreign"
			case "stage":
				r.StageSHA256 = "foreign"
			case "request hash":
				r.RequestSHA256 = "foreign"
			case "request bytes":
				r.Request = []byte("{}")
			case "time":
				r.RecordedAt = at.Add(-time.Second)
			}
			raw, _ := json.Marshal(r)
			j.refreshes[0].data = raw
			if _, err := j.requests(); err == nil {
				t.Fatal("foreign refresh lineage accepted")
			}
		})
	}
}

func TestMaintenanceResumeRefreshEnvelopeCannotReviveMissingCustody(t *testing.T) {
	j, request, _ := resumeRefreshFixture(t)
	s := &maintenanceResumeSession{root: j.root, request: request, journal: j}
	if s.refreshEnvelope(context.Background(), []byte("{}")) == nil || !s.failed || len(j.refreshes) != 0 {
		t.Fatal("unadmitted refresh accepted")
	}
	if _, err := j.child.Stat(resumeRefreshName(0)); !os.IsNotExist(err) || noMaintenanceFence(j.root) {
		t.Fatal("refusal changed fence")
	}
}

func TestMaintenanceResumeRefreshPreservesHistoricalHealthBindings(t *testing.T) {
	s, recovery, now := resumeRecoveryFixture(t)
	oldHealthRequest := s.health.RequestSHA256
	next := nextResumeRefresh(t, s.request, now.Add(time.Second))
	at := now.Add(2 * time.Second)
	if s.journal.recordRefresh(context.Background(), s.request, next, at) != nil {
		t.Fatal("refresh")
	}
	s.request = next
	recovery.RequestSHA256 = next.SHA256()
	if s.health.RequestSHA256 != oldHealthRequest || !s.validResumeRecovery(recovery, at) || noMaintenanceFence(s.root) {
		t.Fatal("refresh rewrote or detached historical health")
	}
	final, finalAt := recoveredBootFixture(t)
	oldFinalRequest := final.recovered.RequestSHA256
	next = nextResumeRefresh(t, final.request, finalAt.Add(time.Second))
	at = finalAt.Add(2 * time.Second)
	if final.journal.recordRefresh(context.Background(), final.request, next, at) != nil {
		t.Fatal("late refresh")
	}
	final.request = next
	if final.recovered.RequestSHA256 != oldFinalRequest || !final.currentRecoveredHealth(at) {
		t.Fatal("late refresh rewrote or detached recovered health")
	}
	if final.currentRecoveredHealth(at.Add(time.Minute)) {
		t.Fatal("refresh made stale health fresh")
	}
}
