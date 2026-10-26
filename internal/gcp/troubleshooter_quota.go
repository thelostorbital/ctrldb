// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"sync"
	"time"
)

// All SDK workers and fallback processes in this controller share the
// project's Troubleshooter quota. Pace individual HTTP attempts, including
// batch members and retries. Other applications can still consume quota;
// the bridges retain their bounded handling of definite 429 responses.
// Keep at most 15 grants in any 61-second window, using a conservative
// per-project budget without wasting capacity when no requests are pending. The
// extra second leaves a margin for transport scheduling.
const troubleshooterWindow = 61 * time.Second
const troubleshooterWindowLimit = 15

type troubleshooterPacer struct {
	mu       sync.Mutex
	projects map[string]*troubleshooterProjectPacer
	window   time.Duration
	limit    int
}

type troubleshooterProjectPacer struct {
	turn   chan struct{}
	issued []time.Time // protected by turn
}

var sharedTroubleshooterPacer = &troubleshooterPacer{window: troubleshooterWindow, limit: troubleshooterWindowLimit}

func (p *troubleshooterPacer) wait(ctx context.Context, project string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	if p.projects == nil {
		p.projects = make(map[string]*troubleshooterProjectPacer)
	}
	q := p.projects[project]
	if q == nil {
		q = &troubleshooterProjectPacer{turn: make(chan struct{}, 1)}
		q.turn <- struct{}{}
		p.projects[project] = q
	}
	p.mu.Unlock()
	// Queue on one project-specific channel so a large matrix does not
	// repeatedly race ownership-renewal reads for the next permit.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-q.turn:
	}
	defer func() { q.turn <- struct{}{} }()
	if err := ctx.Err(); err != nil {
		return err
	}
	for {
		now := time.Now()
		for len(q.issued) > 0 && !now.Before(q.issued[0].Add(p.window)) {
			q.issued = q.issued[1:]
		}
		if len(q.issued) < p.limit {
			break
		}
		timer := time.NewTimer(time.Until(q.issued[0].Add(p.window)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	q.issued = append(q.issued, time.Now())
	return nil
}

// The fixed program receives only a one-byte permit over private inherited
// pipes. Missing/closed pipes fail before the HTTP call. No tokens, tuples,
// response bodies, or credentials enter this protocol.
//
//go:embed troubleshooter_quota.py
var troubleshooterQuotaPrelude string

func troubleshooterProgram(program string) bool {
	switch program {
	case sdkIAMContextProgram, sdkIAMContextBatchProgram, sdkBackupDenyAccessProgram,
		sdkProjectIAMProgram, sdkDiskLabelIAMProgram, sdkNetworkCreateIAMProgram,
		sdkSubnetPermissionsProgram, sdkAddressPermissionsProgram,
		sdkRouterPermissionsProgram, sdkReplicationIAMProgram:
		return true
	}
	return false
}
