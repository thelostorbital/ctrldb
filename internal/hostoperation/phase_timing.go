// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// phaseTimer totals the time spent in fixed, named host checks during one
// backup dispatch, so a failed dispatch can report where its time went. Live
// attempt 123 (11 Dec 2026) spent more than 20 seconds in one storage check on
// a host where attempt 120 needed about 8.5 seconds for a whole backup check;
// the host log named the check but not the slow part. Names are fixed
// identifiers and values are counts and milliseconds, never provider text.
type phaseTimer struct {
	mu     sync.Mutex
	order  []string
	totals map[string]phaseTotal
}

type phaseTotal struct {
	count int
	spent time.Duration
}

type phaseTimerKey struct{}

// phaseTimingPattern admits only the summary phaseTimer.String produces.
var phaseTimingPattern = regexp.MustCompile(`^[a-z]+(-[a-z]+){0,4}=[0-9]+x[0-9]+ms( [a-z]+(-[a-z]+){0,4}=[0-9]+x[0-9]+ms){0,23}$`)

// withPhaseTimer returns a context that records phases into a new timer.
func withPhaseTimer(ctx context.Context) (context.Context, *phaseTimer) {
	t := &phaseTimer{totals: map[string]phaseTotal{}}
	return context.WithValue(ctx, phaseTimerKey{}, t), t
}

// phaseSince adds the time since start to the named phase of the context's
// timer; it does nothing when the context carries none. Use as
// `defer phaseSince(ctx, "name", time.Now())`.
func phaseSince(ctx context.Context, name string, start time.Time) {
	if ctx == nil {
		return
	}
	t, _ := ctx.Value(phaseTimerKey{}).(*phaseTimer)
	if t == nil {
		return
	}
	spent := time.Since(start)
	t.mu.Lock()
	defer t.mu.Unlock()
	total, seen := t.totals[name]
	if !seen {
		if len(t.order) >= 24 {
			return
		}
		t.order = append(t.order, name)
	}
	total.count++
	total.spent += spent
	t.totals[name] = total
}

// String lists each phase in first-seen order as name=<count>x<ms>ms.
func (t *phaseTimer) String() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	parts := make([]string, 0, len(t.order))
	for _, name := range t.order {
		total := t.totals[name]
		parts = append(parts, name+"="+strconv.Itoa(total.count)+"x"+strconv.FormatInt(total.spent.Milliseconds(), 10)+"ms")
	}
	return strings.Join(parts, " ")
}
