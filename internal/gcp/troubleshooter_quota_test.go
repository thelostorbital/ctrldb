// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func TestTroubleshooterPacerCoordinatesConcurrentRequests(t *testing.T) {
	p := troubleshooterPacer{window: 15 * time.Millisecond, limit: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var grants []time.Time
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.wait(ctx, "example-project"); err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			grants = append(grants, time.Now())
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(grants, func(i, j int) bool { return grants[i].Before(grants[j]) })
	if len(grants) != 8 {
		t.Fatal("missing permits", len(grants))
	}
	for i := 0; i+2 < len(grants); i++ {
		if grants[i+2].Sub(grants[i]) < p.window-time.Millisecond {
			t.Fatal("rolling window exceeded", grants)
		}
	}
	if grants[7].Sub(grants[0]) < 3*p.window-time.Millisecond {
		t.Fatal("requests escaped pacing", grants)
	}
}

func TestTroubleshooterPacerCancellationDoesNotReserveCapacity(t *testing.T) {
	p := troubleshooterPacer{window: time.Hour, limit: 1}
	if err := p.wait(context.Background(), "example-project"); err != nil {
		t.Fatal(err)
	}
	before := p.projects["example-project"].issued[0]
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := p.wait(ctx, "example-project"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if !p.projects["example-project"].issued[0].Equal(before) {
		t.Fatal("cancellation reserved a permit")
	}
	if err := p.wait(context.Background(), "another-example-project"); err != nil {
		t.Fatal(err)
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := p.wait(canceled, "unused-example-project"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, ok := p.projects["unused-example-project"]; ok {
		t.Fatal("canceled request consumed quota")
	}
}

func TestTroubleshooterPipesRejectMalformedRequests(t *testing.T) {
	for _, line := range []string{"{}\n", "\"\"\n", "null\n", string(make([]byte, 300)) + "\n"} {
		t.Run(fmt.Sprintf("%x", line[:1]), func(t *testing.T) {
			p, err := newTroubleshooterPipes(context.Background(), &troubleshooterPacer{window: time.Millisecond, limit: 1})
			if err != nil {
				t.Fatal(err)
			}
			defer p.close()
			if _, err = p.requestWriter.Write([]byte(line)); err != nil {
				t.Fatal(err)
			}
			_ = p.grantReader.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if n, err := p.grantReader.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatal("malformed request received permit")
			}
		})
	}
}

// Exercise real inherited descriptors through both process transports. The
// synthetic fixed bridge uses the same dispatch identity as the IAM reader.
func TestTroubleshooterPacingSharedByWorkersAndFallback(t *testing.T) {
	originalPacer := sharedTroubleshooterPacer
	sharedTroubleshooterPacer = &troubleshooterPacer{window: 300 * time.Millisecond, limit: 1}
	defer func() { closeSDKWorkers(); sharedTroubleshooterPacer = originalPacer }()
	root, python := fakeWorkerSDK(t, fakeGcloudMain)
	boundary := workerBoundary(t, root, python)
	original := sdkIAMContextProgram
	sdkIAMContextProgram = "_ctrldb_quota(\"example-quota-transport\")\nprint(\"permitted\")\n"
	defer func() { sdkIAMContextProgram = original }()
	request := runner.Request{Arguments: []string{"-I", "-S", "-c", sdkIAMContextProgram, root, "{}"}, Timeout: 10 * time.Second, StdoutLimitBytes: 1024, StderrLimitBytes: 1024}
	result, err := runPinnedProcess(context.Background(), request, python, boundary.environment)
	if err != nil || string(result.Stdout) != "permitted\n" {
		t.Fatal("worker permit", result, err)
	}
	closeSDKWorkers()
	started := time.Now()
	result, err = runPinnedProcess(context.Background(), request, python, boundary.environment)
	if err != nil || string(result.Stdout) != "permitted\n" {
		t.Fatal("fallback permit", result, err)
	}
	if time.Since(started) < 200*time.Millisecond {
		t.Fatal("fallback did not share worker quota")
	}
	// Queued calls stop under the original timeout and cannot emit evidence.
	// Re-enable workers to exercise cancellation while its quota pipe waits.
	boundary = workerBoundary(t, root, python)
	request.Timeout = 50 * time.Millisecond
	result, err = runPinnedProcess(context.Background(), request, python, boundary.environment)
	var failure *processFailure
	if !errors.As(err, &failure) || failure.kind != processFailureTimeout || len(result.Stdout) != 0 {
		t.Fatal("queued timeout", result, err)
	}
}

func TestTroubleshooterPipeCloseInterruptsIncompleteAndQueuedRequests(t *testing.T) {
	for _, queued := range []bool{false, true} {
		p, err := newTroubleshooterPipes(context.Background(), &troubleshooterPacer{window: time.Hour, limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		if queued {
			_, _ = p.requestWriter.Write([]byte("\"example-project\"\n"))
			var grant [1]byte
			_ = p.grantReader.SetReadDeadline(time.Now().Add(time.Second))
			if n, err := p.grantReader.Read(grant[:]); n != 1 || err != nil || grant[0] != 'G' {
				p.close()
				t.Fatal("first permit", err)
			}
			_, _ = p.requestWriter.Write([]byte("\"example-project\"\n"))
		} else {
			_, _ = p.requestWriter.Write([]byte("incomplete"))
		}
		done := make(chan struct{})
		go func() { p.close(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("pipe shutdown stuck")
		}
	}
}
