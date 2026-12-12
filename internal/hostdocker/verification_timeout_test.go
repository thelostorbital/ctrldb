// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"
)

type delayedCreationAuthority struct {
	*creationJournal
	delay time.Duration
}

func (a *delayedCreationAuthority) BeforeCreate(ctx context.Context, job Job, daemon string) error {
	timer := time.NewTimer(a.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return ctx.Err()
	}
	return a.creationJournal.BeforeCreate(ctx, job, daemon)
}

type observingTransport struct {
	next     http.RoundTripper
	observed func(*http.Request)
}

func (r observingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	r.observed(request)
	return r.next.RoundTrip(request)
}

// The former ten-second outer timeout included both local authority checking
// and gateway verification. Together they could expire before any provider
// request despite a current approval and healthy original engine.
func TestLocalVerificationCanExceedWireTimeoutWithoutExtendingProviderDeadline(t *testing.T) {
	g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	g.state.beforeForward = func(ctx context.Context) error {
		timer := time.NewTimer(6 * time.Second)
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var wireObserved bool
	g.state.backend.http.Transport = observingTransport{g.state.backend.http.Transport, func(r *http.Request) {
		deadline, ok := r.Context().Deadline()
		if !ok || time.Until(deadline) > requestTimeout || time.Until(deadline) <= 0 {
			t.Error("provider timeout changed or exhausted by local checks")
		}
		wireObserved = true
	}}
	journal := &delayedCreationAuthority{&creationJournal{job: job}, 6 * time.Second}
	created, err := g.CreateJob(context.Background(), job, journal)
	if err != nil || created.Receipt().ContainerID != testID || journal.receipt == nil || !wireObserved || mutations.Load() != 1 {
		t.Fatal("local verification prevented one authorized dispatch", err)
	}
	if _, err := g.CreateJob(context.Background(), job, journal); err == nil || mutations.Load() != 1 {
		t.Fatal("budget change allowed replay")
	}
}

func TestVerificationBudgetPreservesCallerCancellation(t *testing.T) {
	for _, phase := range []string{"authority", "gateway"} {
		t.Run(phase, func(t *testing.T) {
			g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			g.state.beforeForward = func(ctx context.Context) error { cancel(); return nil }
			journal := &creationJournal{job: job}
			var authority CreationAuthority = journal
			if phase == "authority" {
				cancel()
				authority = &delayedCreationAuthority{journal, time.Second}
			}
			if _, err := g.CreateJob(ctx, job, authority); err == nil || mutations.Load() != 0 || journal.receipt != nil {
				t.Fatal("canceled validation reached provider")
			}
		})
	}
}
