// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// Refresh only at admission boundaries. The existing dispatch check never
// extends a prepared request's deadline. Do not hold the gate or lock-store
// mutex during catalog reads: original ownership must keep renewing meanwhile.
func (g *approvedDeploymentStorageGate) refreshPrices(ctx context.Context, a control.DeploymentApproval, newStage bool) (bool, error) {
	if g == nil || g.read == nil || g.read.clock == nil || g.journal == nil || g.pricingGate == nil {
		return false, errDeploymentPolicyInsert
	}
	if ctx == nil || ctx.Err() != nil {
		g.mu.Lock()
		g.failed = true
		g.mu.Unlock()
		return false, errDeploymentPolicyInsert
	}
	select {
	case g.pricingGate <- struct{}{}:
		defer func() { <-g.pricingGate }()
	case <-ctx.Done():
		g.mu.Lock()
		g.failed = true
		g.mu.Unlock()
		return false, errDeploymentPolicyInsert
	}
	g.mu.Lock()
	at := g.read.clock().UTC()
	if ctx.Err() != nil || g.failed || at.Before(g.last) || !a.ValidAt(at) || !bytes.Equal(a.JSON(), g.approval.JSON()) || !g.journal.unchanged() {
		g.failed = true
		g.mu.Unlock()
		return false, errDeploymentPolicyInsert
	}
	var recorded struct {
		FreshCost struct {
			Forecast struct{ ValidUntil time.Time }
		}
	}
	record, ok := g.journal.records[g.priceRecord]
	if !ok || json.Unmarshal(record.data, &recorded) != nil || !recorded.FreshCost.Forecast.ValidUntil.Equal(g.until) {
		g.failed = true
		g.mu.Unlock()
		return false, errDeploymentPolicyInsert
	}
	lead := min(30*time.Second, g.read.evidenceTTL/4)
	// A new policy/resource stage needs a quote window of at least one
	// evidence lifetime before preparing permissions and dependencies, or an
	// aging quote can exhaust the fixed deadline before those checks and
	// readback finish. A longer-lived quote is reused (owner decision
	// 2026-10-13: prices are checked once up front, quotes last 60 minutes).
	if newStage {
		lead = g.read.evidenceTTL
	}
	if at.Add(lead).Before(g.until) {
		_, err := g.parts.ReviewApproval(a, g.seconds, at)
		if err != nil {
			g.failed = true
		}
		g.mu.Unlock()
		return false, err
	}
	original := g.parts
	g.mu.Unlock()
	fresh, err := g.read.refreshDeploymentCost(ctx, a, original, g.seconds)
	g.mu.Lock()
	defer g.mu.Unlock()
	fail := func() (bool, error) { g.failed = true; return false, errDeploymentPolicyInsert }
	now := g.read.clock().UTC()
	if err != nil || g.failed || now.Before(g.last) || now.Before(at) || ctx.Err() != nil || !a.ValidAt(now) || !g.journal.unchanged() {
		return fail()
	}
	review, err := fresh.ReviewApproval(a, g.seconds, now)
	var cost struct {
		Forecast struct {
			SubtotalMicros int64
			ValidUntil     time.Time
		}
	}
	if err != nil || json.Unmarshal(review, &cost) != nil || cost.Forecast.SubtotalMicros > g.estimate || !now.Before(cost.Forecast.ValidUntil) || g.priceSequence >= 256 {
		return fail()
	}
	g.priceSequence++
	key := fmt.Sprintf("prices-%d", g.priceSequence)
	if err := g.journal.write(key, struct {
		Schema, ApprovalSHA256, PreviousRecord, PreviousSHA256 string
		FreshCost                                              json.RawMessage
	}{"DeploymentPriceRefreshV1", a.Scope().EnvelopeSHA256, g.priceRecord, backupHash(g.journal.records[g.priceRecord].data), review}); err != nil {
		return fail()
	}
	finished := g.read.clock().UTC()
	if finished.Before(now) || !finished.Before(cost.Forecast.ValidUntil) || !a.ValidAt(finished) || ctx.Err() != nil || !g.journal.unchanged() {
		return fail()
	}
	g.parts, g.until, g.last, g.priceRecord = fresh, cost.Forecast.ValidUntil, finished, key
	return true, nil
}
