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
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const graceDispatchLimit = 16384

type applicationGraceDispatchRecord struct {
	Schema               string                       `json:"schema"`
	Scope                applicationGraceHistoryScope `json:"scope"`
	Sequence             int                          `json:"sequence"`
	PreviousResultSHA256 string                       `json:"previousResultSHA256"`
	StartedAt            time.Time                    `json:"startedAt"`
}
type applicationGraceDispatchResult struct {
	Schema         string                            `json:"schema"`
	DispatchSHA256 string                            `json:"dispatchSHA256"`
	State          string                            `json:"state"`
	Reason         string                            `json:"reason"`
	MutationSHA256 string                            `json:"mutationSHA256"`
	Reaped         *hostmongo.ApplicationGraceReaped `json:"reaped,omitempty"`
	RecordedAt     time.Time                         `json:"recordedAt"`
}
type applicationGraceTerminalRecord struct {
	Schema         string                       `json:"schema"`
	Scope          applicationGraceHistoryScope `json:"scope"`
	DispatchSHA256 string                       `json:"dispatchSHA256"`
	Reason         string                       `json:"reason"`
	RecordedAt     time.Time                    `json:"recordedAt"`
}
type applicationGraceDispatchJournal struct {
	scope    applicationGraceHistoryScope
	files    map[string]*enrollmentFileRecord
	count    int
	previous string
	last     time.Time
	terminal bool
	current  *applicationGraceDispatchRecord
	mutation *hostmongo.ApplicationGraceReapIntent
}

func graceDispatchName(sequence int, stage string) string {
	return fmt.Sprintf("run-%08d.%s.json", sequence, stage)
}

// This directory has no recovery-by-replay path. Every earlier run must have a
// complete read-only deferral. A terminal record consumes scope permanently;
// an incomplete or ambiguous dispatch prevents every subsequent dispatch.
// The caller independently holds native exclusion and binds this directory.
func loadApplicationGraceDispatchJournal(root *os.Root, scope applicationGraceHistoryScope, now time.Time) (*applicationGraceDispatchJournal, error) {
	fail := func() (*applicationGraceDispatchJournal, error) { return nil, ErrApplicationRotationRequest }
	if root == nil || !scope.valid() || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	names, err := graceDispatchNames(root)
	if err != nil {
		return fail()
	}
	j := &applicationGraceDispatchJournal{scope: scope, files: map[string]*enrollmentFileRecord{}}
	for _, name := range names {
		before, err := root.Lstat(name)
		if err != nil {
			return fail()
		}
		raw, err := readEnrollmentFile(root, name, 128<<10)
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) {
			return fail()
		}
		j.files[name] = &enrollmentFileRecord{raw, after}
	}
	var terminal applicationGraceTerminalRecord
	if file := j.files["terminal.json"]; file != nil {
		if !decodeAutomationRecord(file.data, &terminal) || terminal.Schema != "HostApplicationGraceTerminalV1" || terminal.Scope != scope || !hashPattern.MatchString(terminal.DispatchSHA256) || terminal.RecordedAt.IsZero() || terminal.RecordedAt.Location() != time.UTC || terminal.RecordedAt.After(now) || terminal.Reason != "locked" && terminal.Reason != "scope-ended" {
			return fail()
		}
		j.terminal = true
	}
	seenTerminal := false
	consumed := 0
	if j.terminal {
		consumed++
	}
	for sequence := 1; sequence <= graceDispatchLimit; sequence++ {
		dispatch := j.files[graceDispatchName(sequence, "dispatch")]
		if dispatch == nil {
			break
		}
		var d applicationGraceDispatchRecord
		if !decodeAutomationRecord(dispatch.data, &d) || d.Schema != "HostApplicationGraceDispatchV1" || d.Scope != scope || d.Sequence != sequence || d.PreviousResultSHA256 != j.previous || d.StartedAt.IsZero() || d.StartedAt.Location() != time.UTC || d.StartedAt.Before(j.last) || d.StartedAt.After(now) {
			return fail()
		}
		consumed++
		result := j.files[graceDispatchName(sequence, "result")]
		// A durable terminal with a lost final receipt still blocks execution. It
		// is not treated as a successful operation or repaired by this loader.
		if result == nil {
			return fail()
		}
		var r applicationGraceDispatchResult
		if !decodeAutomationRecord(result.data, &r) || r.Schema != "HostApplicationGraceDispatchResultV1" || r.DispatchSHA256 != maintenanceDigest(dispatch.data) || r.RecordedAt.Location() != time.UTC || r.RecordedAt.Before(d.StartedAt) || r.RecordedAt.After(now) {
			return fail()
		}
		mutation := j.files[graceDispatchName(sequence, "mutation")]
		if mutation != nil {
			consumed++
		}
		switch r.State {
		case "deferred":
			if mutation != nil || r.MutationSHA256 != "" || r.Reaped != nil || r.Reason != "grace-period" && r.Reason != "recent-use" && r.Reason != "history-warmup" {
				return fail()
			}
		case "locked":
			var intent hostmongo.ApplicationGraceReapIntent
			if mutation == nil || !decodeAutomationRecord(mutation.data, &intent) || r.Reaped == nil || r.Reaped.Intent != intent || !nativeGraceReapedMatches(scope, *r.Reaped, r.RecordedAt) || r.MutationSHA256 != maintenanceDigest(mutation.data) || r.Reason != "locked" || !j.terminal || terminal.DispatchSHA256 != r.DispatchSHA256 || terminal.Reason != "locked" || terminal.RecordedAt.Before(d.StartedAt) || terminal.RecordedAt.After(r.RecordedAt) {
				return fail()
			}
		case "scope-ended":
			if mutation != nil || r.MutationSHA256 != "" || r.Reaped != nil || r.Reason != "scope-ended" || !j.terminal || terminal.DispatchSHA256 != r.DispatchSHA256 || terminal.Reason != "scope-ended" || terminal.RecordedAt.Before(d.StartedAt) || terminal.RecordedAt.After(r.RecordedAt) {
				return fail()
			}
		default:
			return fail()
		}
		consumed++
		j.count = sequence
		j.previous = maintenanceDigest(result.data)
		j.last = r.RecordedAt
		if r.State != "deferred" {
			seenTerminal = true
			break
		}
	}
	if consumed != len(j.files) || j.terminal && !seenTerminal || j.check(root) != nil {
		return fail()
	}
	return j, nil
}

func graceDispatchNames(root *os.Root) ([]string, error) {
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
	entries, readErr := dir.ReadDir(graceDispatchLimit*3 + 2)
	closeErr := dir.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > graceDispatchLimit*3+1 {
		return nil, ErrApplicationRotationRequest
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.Type().IsRegular() {
			return nil, ErrApplicationRotationRequest
		}
		names = append(names, e.Name())
	}
	return names, nil
}
func (j *applicationGraceDispatchJournal) check(root *os.Root) error {
	if j == nil || root == nil {
		return ErrApplicationRotationRequest
	}
	names, err := graceDispatchNames(root)
	if err != nil || len(names) != len(j.files) {
		return ErrApplicationRotationRequest
	}
	for _, name := range names {
		file := j.files[name]
		if file == nil {
			return ErrApplicationRotationRequest
		}
		before, err := root.Lstat(name)
		if err != nil || !os.SameFile(before, file.identity) {
			return ErrApplicationRotationRequest
		}
		raw, err := readEnrollmentFile(root, name, 128<<10)
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) || string(raw) != string(file.data) {
			return ErrApplicationRotationRequest
		}
	}
	return nil
}
func (j *applicationGraceDispatchJournal) write(root *os.Root, name string, value any) error {
	if j.check(root) != nil || j.files[name] != nil {
		return ErrApplicationRotationRequest
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > 128<<10 {
		return ErrApplicationRotationRequest
	}
	identity, err := writeEnrollmentFileIdentity(root, name, raw)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	j.files[name] = &enrollmentFileRecord{raw, identity}
	return j.check(root)
}
func (j *applicationGraceDispatchJournal) begin(ctx context.Context, root *os.Root, now time.Time) error {
	if ctx == nil || ctx.Err() != nil || j == nil || j.terminal || j.current != nil || j.count >= graceDispatchLimit || now.IsZero() || now.Location() != time.UTC || now.Before(j.last) {
		return ErrApplicationRotationRequest
	}
	d := applicationGraceDispatchRecord{"HostApplicationGraceDispatchV1", j.scope, j.count + 1, j.previous, now}
	if j.write(root, graceDispatchName(d.Sequence, "dispatch"), d) != nil {
		return ErrApplicationRotationRequest
	}
	j.current = &d
	return ctx.Err()
}
func (j *applicationGraceDispatchJournal) beforeMutation(ctx context.Context, root *os.Root, i hostmongo.ApplicationGraceReapIntent) error {
	if ctx == nil || ctx.Err() != nil || j == nil || j.current == nil || j.terminal || j.mutation != nil || i.StartedAt.Before(j.current.StartedAt) || i.StartedAt.Location() != time.UTC {
		return ErrApplicationRotationRequest
	}
	if j.write(root, graceDispatchName(j.current.Sequence, "mutation"), i) != nil {
		return ErrApplicationRotationRequest
	}
	copy := i
	j.mutation = &copy
	return ctx.Err()
}

// Outcome writes are permitted after cancellation so known terminal scope is
// not lost. They never dispatch a database command or erase an ambiguous intent.
func (j *applicationGraceDispatchJournal) finish(root *os.Root, state, reason string, reaped *hostmongo.ApplicationGraceReaped, now time.Time) error {
	if j == nil || j.current == nil || now.Location() != time.UTC || now.Before(j.current.StartedAt) {
		return ErrApplicationRotationRequest
	}
	d := j.files[graceDispatchName(j.current.Sequence, "dispatch")]
	if d == nil {
		return ErrApplicationRotationRequest
	}
	r := applicationGraceDispatchResult{Schema: "HostApplicationGraceDispatchResultV1", DispatchSHA256: maintenanceDigest(d.data), State: state, Reason: reason, Reaped: reaped, RecordedAt: now}
	switch state {
	case "deferred":
		if j.mutation != nil || reaped != nil || reason != "grace-period" && reason != "recent-use" && reason != "history-warmup" {
			return ErrApplicationRotationRequest
		}
	case "scope-ended":
		if j.mutation != nil || reaped != nil || reason != "scope-ended" {
			return ErrApplicationRotationRequest
		}
	case "locked":
		if j.mutation == nil || reaped == nil || reaped.Intent != *j.mutation || !nativeGraceReapedMatches(j.scope, *reaped, now) || reason != "locked" {
			return ErrApplicationRotationRequest
		}
		r.MutationSHA256 = maintenanceDigest(j.files[graceDispatchName(j.current.Sequence, "mutation")].data)
	default:
		return ErrApplicationRotationRequest
	}
	if state != "deferred" {
		terminal := applicationGraceTerminalRecord{"HostApplicationGraceTerminalV1", j.scope, r.DispatchSHA256, reason, now}
		if j.write(root, "terminal.json", terminal) != nil {
			return ErrApplicationRotationRequest
		}
		j.terminal = true
	}
	if j.write(root, graceDispatchName(j.current.Sequence, "result"), r) != nil {
		return ErrApplicationRotationRequest
	}
	j.count = j.current.Sequence
	j.previous = maintenanceDigest(j.files[graceDispatchName(j.count, "result")].data)
	j.last = now
	j.current = nil
	return nil
}

// Existing native actors call this while holding the shared gate. It is only
// an absence-of-in-flight-command check, never a source of grace authority.
// Even an interrupted read-only dispatch is uncertain and blocks handoff.
func observeCompletedGraceDispatches(root *os.Root, now time.Time) (string, error) {
	if root == nil || now.IsZero() || now.Location() != time.UTC {
		return "", ErrApplicationRotationRequest
	}
	_, err := root.Lstat(graceWorkerDirectory)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", ErrApplicationRotationRequest
	}
	dirs, err := openGraceWorkerDirectories(root)
	if err != nil {
		return "", err
	}
	defer dirs.close()
	names, err := graceDispatchNames(dirs.dispatches)
	if err != nil {
		return "", err
	}
	if len(names) == 0 {
		return maintenanceDigest([]byte("[]")), nil
	}
	raw, err := readEnrollmentFile(dirs.dispatches, graceDispatchName(1, "dispatch"), 128<<10)
	var first applicationGraceDispatchRecord
	if err != nil || !decodeAutomationRecord(raw, &first) {
		return "", ErrApplicationRotationRequest
	}
	j, err := loadApplicationGraceDispatchJournal(dirs.dispatches, first.Scope, now)
	if err != nil {
		return "", err
	}
	slices.Sort(names)
	type entry struct{ Name, SHA256 string }
	entries := make([]entry, 0, len(names))
	for _, name := range names {
		file := j.files[name]
		if file == nil {
			return "", ErrApplicationRotationRequest
		}
		entries = append(entries, entry{name, maintenanceDigest(file.data)})
	}
	digest, err := json.Marshal(entries)
	if err != nil || j.check(dirs.dispatches) != nil || dirs.check(root) != nil {
		return "", ErrApplicationRotationRequest
	}
	return maintenanceDigest(digest), nil
}
func graceDispatchesQuiescent(root *os.Root) bool {
	_, err := observeCompletedGraceDispatches(root, walltime.Now())
	return err == nil
}
