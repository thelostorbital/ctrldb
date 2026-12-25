// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

const graceHistoryLimit = 16384
const graceHistoryRecordLimit = 4096

// These records are observations, never execution authority. The caller must
// hold the native automation gate and independently authenticate the original
// scheduling intent/delegation and current host and slot before using them.
// The supplied root must be the dedicated directory for that scheduling intent.
// No mutation intent, retry permission or terminal delegation state is restored
// from this journal. In particular, a clear history cannot revive ended scope.
// The executor must journal dispatch before collecting samples: an interrupted
// read/write cannot be treated as a successful zero-use run on restart.
// Capacity exhaustion fails closed; this store never prunes evidence implicitly.
type applicationGraceHistoryScope struct {
	AuthorizationSHA256    string `json:"authorizationSHA256"`
	DelegationSHA256       string `json:"delegationSHA256"`
	SchedulingIntentSHA256 string `json:"schedulingIntentSHA256"`
	UserID                 string `json:"userId"`
	ReplicaSet             string `json:"replicaSet"`
	Node                   string `json:"node"`
	User                   string `json:"user"`
}

type applicationGraceHistoryRecord struct {
	Schema         string                           `json:"schema"`
	Sequence       int                              `json:"sequence"`
	PreviousSHA256 string                           `json:"previousSHA256"`
	Scope          applicationGraceHistoryScope     `json:"scope"`
	Connections    hostmongo.ApplicationConnections `json:"connections"`
	RecordedAt     time.Time                        `json:"recordedAt"`
}

type applicationGraceHistory struct {
	scope   applicationGraceHistoryScope
	files   []*enrollmentFileRecord
	records []applicationGraceHistoryRecord
}

func (s applicationGraceHistoryScope) valid() bool {
	for _, hash := range []string{s.AuthorizationSHA256, s.DelegationSHA256, s.SchedulingIntentSHA256} {
		if !hashPattern.MatchString(hash) || strings.Trim(hash, "0") == "" {
			return false
		}
	}
	// MongoDB UUIDs are represented as exactly 32 lowercase hex digits here.
	if len(s.UserID) != 32 || strings.Trim(s.UserID, "0") == "" {
		return false
	}
	for _, c := range s.UserID {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	for _, value := range []string{s.ReplicaSet, s.Node, s.User} {
		if value == "" || len(value) > 253 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
			return false
		}
	}
	return true
}

func graceHistoryName(sequence int) string { return fmt.Sprintf("use-%08d.json", sequence) }

// A complete, fsynced observation may be read after restart even if its caller
// never received success: retaining a positive observation is conservative.
// Partial files, gaps, unknown files and changed scope are not recoverable here.
func readApplicationGraceHistory(ctx context.Context, root *os.Root, scope applicationGraceHistoryScope, now time.Time) (*applicationGraceHistory, error) {
	if ctx == nil || ctx.Err() != nil || root == nil || !scope.valid() || now.IsZero() || now.Location() != time.UTC {
		return nil, ErrApplicationRotationRequest
	}
	names, err := graceHistoryNames(root)
	if err != nil {
		return nil, err
	}
	h := &applicationGraceHistory{scope: scope}
	previous := ""
	var last time.Time
	for index, name := range names {
		if ctx.Err() != nil || name != graceHistoryName(index+1) {
			return nil, ErrApplicationRotationRequest
		}
		before, err := root.Lstat(name)
		if err != nil {
			return nil, ErrApplicationRotationRequest
		}
		raw, err := readEnrollmentFile(root, name, graceHistoryRecordLimit)
		after, statErr := root.Lstat(name)
		var record applicationGraceHistoryRecord
		if err != nil || statErr != nil || !os.SameFile(before, after) || !decodeAutomationRecord(raw, &record) || record.Schema != "HostApplicationGraceUseV1" || record.Sequence != index+1 || record.PreviousSHA256 != previous || record.Scope != scope || !validGraceHistorySample(record.Connections, scope, record.RecordedAt) || record.RecordedAt.After(now) || !last.IsZero() && record.Connections.StartedAt.Before(last) {
			return nil, ErrApplicationRotationRequest
		}
		h.files = append(h.files, &enrollmentFileRecord{data: raw, identity: after})
		h.records = append(h.records, record)
		previous, last = maintenanceDigest(raw), record.RecordedAt
	}
	if h.check(ctx, root) != nil {
		return nil, ErrApplicationRotationRequest
	}
	return h, nil
}

func graceHistoryNames(root *os.Root) ([]string, error) {
	if root == nil {
		return nil, ErrApplicationRotationRequest
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, ErrApplicationRotationRequest
	}
	info, statErr := dir.Stat()
	if statErr != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !hostfs.OwnedByCurrentUser(dir) {
		_ = dir.Close()
		return nil, ErrApplicationRotationRequest
	}
	entries, readErr := dir.ReadDir(graceHistoryLimit + 1)
	closeErr := dir.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > graceHistoryLimit {
		return nil, ErrApplicationRotationRequest
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return nil, ErrApplicationRotationRequest
		}
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	return names, nil
}

func validGraceHistorySample(c hostmongo.ApplicationConnections, scope applicationGraceHistoryScope, recorded time.Time) bool {
	return recorded.Location() == time.UTC && !recorded.IsZero() && c.ReplicaSet == scope.ReplicaSet && c.Node == scope.Node && c.User == scope.User && c.AuthDB == "admin" && c.Active >= 0 && c.Active <= 10000 && c.Idle >= 0 && c.Idle <= 10000 && c.Active+c.Idle <= 10000 && c.StartedAt.Location() == time.UTC && !c.StartedAt.IsZero() && c.ObservedAt.Location() == time.UTC && !c.ObservedAt.Before(c.StartedAt) && !c.ObservedAt.After(recorded) && !recorded.After(c.StartedAt.Add(30*time.Second))
}

// Pin all acknowledged bytes and inodes for this invocation. Unprivileged
// edits, truncation and replacement are refused; trusted host root remains
// outside the native host integrity guarantee, as for other host journals.
func (h *applicationGraceHistory) check(ctx context.Context, root *os.Root) error {
	if h == nil || ctx == nil || ctx.Err() != nil || root == nil || !h.scope.valid() || len(h.files) != len(h.records) {
		return ErrApplicationRotationRequest
	}
	names, err := graceHistoryNames(root)
	if err != nil || len(names) != len(h.files) {
		return ErrApplicationRotationRequest
	}
	for index, name := range names {
		file := h.files[index]
		if ctx.Err() != nil || name != graceHistoryName(index+1) || file == nil {
			return ErrApplicationRotationRequest
		}
		before, err := root.Lstat(name)
		if err != nil || !os.SameFile(before, file.identity) {
			return ErrApplicationRotationRequest
		}
		raw, err := readEnrollmentFile(root, name, graceHistoryRecordLimit)
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) || string(raw) != string(file.data) {
			return ErrApplicationRotationRequest
		}
	}
	return ctx.Err()
}

// Persist the sample BEFORE evaluating eligibility, including active/idle users.
// Failure leaves any partial record in place; no deletion or retry is attempted.
func (h *applicationGraceHistory) observe(ctx context.Context, root *os.Root, c hostmongo.ApplicationConnections, now time.Time) error {
	if h.check(ctx, root) != nil || len(h.records) >= graceHistoryLimit || !validGraceHistorySample(c, h.scope, now) {
		return ErrApplicationRotationRequest
	}
	previous := ""
	if len(h.records) > 0 {
		last := len(h.records) - 1
		if c.StartedAt.Before(h.records[last].RecordedAt) {
			return ErrApplicationRotationRequest
		}
		previous = maintenanceDigest(h.files[last].data)
	}
	record := applicationGraceHistoryRecord{"HostApplicationGraceUseV1", len(h.records) + 1, previous, h.scope, c, now}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > graceHistoryRecordLimit || ctx.Err() != nil {
		return ErrApplicationRotationRequest
	}
	identity, err := writeEnrollmentFileIdentity(root, graceHistoryName(record.Sequence), raw)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	h.files = append(h.files, &enrollmentFileRecord{data: raw, identity: identity})
	h.records = append(h.records, record)
	return h.check(ctx, root)
}

// No sample is interpreted as evidence of zero use. An empty history, a gap
// longer than the five-minute cadence plus the 30-second observation allowance,
// requires a fresh five-minute observation baseline; clock rollback is refused. A
// current sample must be at most 30 seconds old. The exact five-minute recent-use
// boundary remains blocked; it becomes eligible only after that boundary.
// recentUse is separate so the executor can publish stale_credential_in_use even
// when history is also too short or stale. This function grants no authority.
func (h *applicationGraceHistory) eligibility(ctx context.Context, root *os.Root, now time.Time) (eligible, recentUse bool, err error) {
	if h.check(ctx, root) != nil || now.IsZero() || now.Location() != time.UTC {
		return false, false, ErrApplicationRotationRequest
	}
	if len(h.records) == 0 {
		return false, false, nil
	}
	var baseline, previous time.Time
	for _, r := range h.records {
		if r.RecordedAt.After(now) {
			return false, false, ErrApplicationRotationRequest
		}
		c := r.Connections
		if baseline.IsZero() || c.StartedAt.Sub(previous) > 5*time.Minute+30*time.Second {
			baseline = c.ObservedAt
		}
		if (c.Active != 0 || c.Idle != 0) && !c.ObservedAt.Before(now.Add(-5*time.Minute)) {
			recentUse = true
		}
		previous = c.ObservedAt
	}
	return !recentUse && !now.Before(baseline.Add(5*time.Minute)) && !now.After(previous.Add(30*time.Second)), recentUse, nil
}
