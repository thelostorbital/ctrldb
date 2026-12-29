// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestInProcessGatewayPreservesDurableLifecycle(t *testing.T) {
	g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	var checks atomic.Int32
	g.state.beforeForward = func(context.Context) error { checks.Add(1); return nil }
	journal := &startJournal{creationJournal: &creationJournal{job: job}}
	created, err := g.CreateJob(context.Background(), job, journal)
	if err != nil {
		t.Fatal(err)
	}
	started, err := created.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if started.Receipt().ContainerID != testID || journal.started == nil || mutations.Load() != 2 || checks.Load() != 3 {
		t.Fatal("gateway lifecycle bypassed guard or journal", checks.Load())
	}
	if _, err := created.Start(context.Background()); err == nil || mutations.Load() != 2 {
		t.Fatal("gateway repeated start")
	}
}

func TestInProcessGatewayRefusesUnboundJobsAndMissingGuard(t *testing.T) {
	for _, fault := range []string{"missing guard", "different job"} {
		t.Run(fault, func(t *testing.T) {
			g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
			journal := &creationJournal{job: job}
			if fault == "different job" {
				g.state.beforeForward = func(context.Context) error { return nil }
				job.digest = "changed"
			}
			if _, err := g.CreateJob(context.Background(), job, journal); err == nil || journal.intent || mutations.Load() != 0 {
				t.Fatal("unbound job reached authority or provider")
			}
		})
	}
}

func TestInProcessGatewayGuardLossClosesBackendWithoutPanic(t *testing.T) {
	g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	g.state.beforeForward = func(context.Context) error { return errors.New("lost ownership") }
	journal := &creationJournal{job: job}
	if _, err := g.CreateJob(context.Background(), job, journal); err == nil || !journal.intent || mutations.Load() != 0 {
		t.Fatal("guard refusal reached provider or skipped durable intent")
	}
	select {
	case <-g.state.backend.done:
	default:
		t.Fatal("guard failure left backend open")
	}
}

func TestInProcessGatewayCollectsBoundedBinaryLogs(t *testing.T) {
	started, journal, starts := completionFixture(t, "gateway")
	if started.created.client.gateway == nil {
		t.Fatal("fixture bypassed gateway")
	}
	completed, err := started.Collect(context.Background(), time.Second)
	if err != nil || journal.completion == nil || completed.Receipt().ContainerID != testID || completed.Receipt().ProviderQuiescenceVerified || starts.Load() != 1 {
		t.Fatal("gateway collection lost durable evidence", err)
	}
}

func TestInProcessGatewayLossBeforeStartDoesNotStart(t *testing.T) {
	g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	var lost atomic.Bool
	g.state.beforeForward = func(context.Context) error {
		if lost.Load() {
			return errors.New("lost ownership")
		}
		return nil
	}
	journal := &startJournal{creationJournal: &creationJournal{job: job}}
	created, err := g.CreateJob(context.Background(), job, journal)
	if err != nil {
		t.Fatal(err)
	}
	lost.Store(true)
	if _, err := created.Start(context.Background()); err == nil || journal.started != nil || mutations.Load() != 1 {
		t.Fatal("lost guard permitted start")
	}
}
