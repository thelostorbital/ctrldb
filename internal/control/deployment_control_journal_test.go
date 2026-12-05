// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func controlJournalFixture(t *testing.T) (*deploymentControlBucketJournal, *coordinatorClock) {
	t.Helper()
	_, approval, clock := deploymentApprovalFixture(t)
	j, err := prepareDeploymentControlBucketJournal(fixtureStateDirectory(t), approval, []byte(`{"syntheticAdmission":true}`), clock.Now().Add(time.Minute), clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	return j, clock
}

func TestControlBucketJournalPreservesOriginalAttempt(t *testing.T) {
	j, clock := controlJournalFixture(t)
	if err := j.recordResponse([]byte(`{}`), true, clock.Now(), clock.Now()); err == nil {
		t.Fatal("response without dispatch accepted")
	}
	clock.Advance(time.Second)
	request, err := j.dispatchRequest(clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	expected := bytes.Clone(request.Body)
	request.Body[0] = '!'
	if !bytes.Equal(j.request.Body, expected) {
		t.Fatal("request aliases caller")
	}
	if _, err := j.dispatchRequest(clock.Now()); err == nil {
		t.Fatal("second dispatch accepted")
	}
	raw := []byte("{partial\nresponse")
	original := bytes.Clone(raw)
	if err := j.recordResponse(raw, false, clock.Now(), clock.Now().Add(time.Second)); err == nil {
		t.Fatal("transport failure treated as success")
	}
	raw[0] = '!'
	saved, err := readPrivateFile(j.path("response"), deploymentControlJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Response           []byte
		TransportSucceeded bool
	}
	if json.Unmarshal(saved, &result) != nil || result.TransportSucceeded || !bytes.Equal(result.Response, original) {
		t.Fatal("original partial response lost")
	}
	if err := j.recordResponse([]byte(`{}`), true, clock.Now(), clock.Now()); err == nil {
		t.Fatal("second response accepted")
	}
	if _, err := prepareDeploymentControlBucketJournal(j.directory, j.approval, []byte(`{}`), j.until, j.intendedAt); err == nil {
		t.Fatal("journal reopened")
	}
	for _, kind := range []string{"intent", "response"} {
		info, err := os.Stat(j.path(kind))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("non-private record", err)
		}
	}
}

func TestControlBucketJournalRejectsInvalidPreparation(t *testing.T) {
	for _, fault := range []string{"approval", "expired", "zero deadline", "stale deadline", "malformed admission", "missing admission", "oversized admission", "intent conflict", "response conflict", "directory permissions", "directory symlink"} {
		t.Run(fault, func(t *testing.T) {
			_, approval, clock := deploymentApprovalFixture(t)
			directory := fixtureStateDirectory(t)
			admission, at, until := []byte(`{}`), clock.Now(), clock.Now().Add(time.Minute)
			path := filepath.Join(directory.path, "deployment-control-"+approval.Scope().OperationID+".")
			switch fault {
			case "approval":
				approval = DeploymentApproval{}
			case "expired":
				at = approval.ValidUntil()
			case "zero deadline":
				until = time.Time{}
			case "stale deadline":
				until = at
			case "malformed admission":
				admission = []byte(`{`)
			case "missing admission":
				admission = nil
			case "oversized admission":
				admission = bytes.Repeat([]byte(" "), (128<<10)+1)
			case "intent conflict", "response conflict":
				kind := "intent"
				if fault == "response conflict" {
					kind = "response"
				}
				if err := os.WriteFile(path+kind+".json", []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory permissions":
				if err := os.Chmod(directory.path, 0755); err != nil {
					t.Fatal(err)
				}
			case "directory symlink":
				link := directory.path + "-link"
				if err := os.Symlink(directory.path, link); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Remove(link) })
				directory.path = link
			}
			if _, err := prepareDeploymentControlBucketJournal(directory, approval, admission, until, at); err == nil {
				t.Fatal("invalid preparation accepted")
			}
		})
	}
}

func TestControlBucketJournalStopsDispatchOnDrift(t *testing.T) {
	for _, fault := range []string{"expiry", "backward clock", "changed intent", "replaced intent", "response conflict", "directory replacement"} {
		t.Run(fault, func(t *testing.T) {
			j, clock := controlJournalFixture(t)
			at := clock.Now()
			switch fault {
			case "expiry":
				at = j.until
			case "backward clock":
				at = at.Add(-time.Second)
			case "changed intent":
				if err := os.WriteFile(j.path("intent"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "replaced intent":
				raw := j.records["intent"].data
				replacement := filepath.Join(j.directory.path, "replacement.json")
				if err := os.WriteFile(replacement, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(replacement, j.path("intent")); err != nil {
					t.Fatal(err)
				}
			case "response conflict":
				if err := os.WriteFile(j.path("response"), []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory replacement":
				old := j.directory.path + "-original"
				if err := os.Rename(j.directory.path, old); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(old) })
				if err := os.Mkdir(j.directory.path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := j.dispatchRequest(at); err == nil {
				t.Fatal("unsafe dispatch accepted")
			}
			if _, err := j.dispatchRequest(clock.Now()); err == nil {
				t.Fatal("failed attempt retried")
			}
		})
	}
}

func TestControlBucketJournalRecordsLateAndInvalidOutcomes(t *testing.T) {
	for _, fault := range []string{"none", "expired", "backward", "wrong dispatch", "slow", "empty", "write conflict", "changed intent"} {
		t.Run(fault, func(t *testing.T) {
			j, clock := controlJournalFixture(t)
			at := clock.Now()
			if _, err := j.dispatchRequest(at); err != nil {
				t.Fatal(err)
			}
			raw, received := []byte(`{"synthetic":true}`), at.Add(time.Second)
			switch fault {
			case "expired":
				received = j.until
			case "backward":
				received = at.Add(-time.Second)
			case "wrong dispatch":
				at = at.Add(time.Second)
			case "slow":
				received = at.Add(31 * time.Second)
			case "empty":
				raw = nil
			case "write conflict":
				if err := os.WriteFile(j.path("response"), []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed intent":
				if err := os.WriteFile(j.path("intent"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := j.recordResponse(raw, true, at, received)
			if (err == nil) != (fault == "none") {
				t.Fatal("unexpected result", err)
			}
			if fault != "write conflict" && fault != "changed intent" {
				saved, err := readPrivateFile(j.path("response"), deploymentControlJournalLimit)
				if err != nil {
					t.Fatal("late/invalid response not preserved", err)
				}
				var result struct{ Response []byte }
				if json.Unmarshal(saved, &result) != nil || !bytes.Equal(result.Response, raw) {
					t.Fatal("response changed")
				}
			}
			if err := j.recordResponse(raw, true, at, received); err == nil {
				t.Fatal("response retried")
			}
		})
	}
}

func TestControlBucketJournalConcurrentDispatchIsSingleUse(t *testing.T) {
	j, clock := controlJournalFixture(t)
	results := make(chan bool, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := j.dispatchRequest(clock.Now()); results <- err == nil }()
	}
	wg.Wait()
	close(results)
	successes := 0
	for result := range results {
		if result {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal("concurrent attempts accepted", successes)
	}
}

func TestControlBucketJournalPinsReviewedIntentAndDeadline(t *testing.T) {
	plan, approval, clock := deploymentApprovalFixture(t)
	admission := []byte(`{"syntheticAdmission":true}`)
	originalAdmission := bytes.Clone(admission)
	j, err := prepareDeploymentControlBucketJournal(fixtureStateDirectory(t), approval, admission, approval.ValidUntil().Add(time.Hour), clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	admission[0] = '!'
	saved, err := readPrivateFile(j.path("intent"), deploymentControlJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	var intent struct {
		Approval   json.RawMessage
		Request    json.RawMessage
		Admission  []byte
		ValidUntil time.Time
	}
	expected, err := plan.ControlBucketRequest(clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(saved, &intent) != nil || !bytes.Equal(intent.Approval, approval.JSON()) || !bytes.Equal(intent.Request, request) || !bytes.Equal(intent.Admission, originalAdmission) || !intent.ValidUntil.Equal(approval.ValidUntil()) || !j.until.Equal(approval.ValidUntil()) {
		t.Fatal("intent changed exact review, admission or approval deadline")
	}
}

func TestControlBucketJournalRejectsOversizeResponseWithoutRetry(t *testing.T) {
	j, clock := controlJournalFixture(t)
	if _, err := j.dispatchRequest(clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := j.recordResponse(make([]byte, (128<<10)+1), true, clock.Now(), clock.Now()); err == nil {
		t.Fatal("oversize response accepted")
	}
	if err := j.recordResponse([]byte(`{}`), true, clock.Now(), clock.Now()); err == nil {
		t.Fatal("failed persistence retried")
	}
	if _, err := os.Lstat(j.path("response")); !os.IsNotExist(err) {
		t.Fatal("oversize response persisted", err)
	}
}
