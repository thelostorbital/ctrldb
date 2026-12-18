// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func graceHistoryFixture(t *testing.T) (*os.Root, applicationGraceHistoryScope, time.Time) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	scope := applicationGraceHistoryScope{strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 32), "rs-test", "node.test.internal", "app-a"}
	return root, scope, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}
func graceHistorySample(s applicationGraceHistoryScope, at time.Time, active, idle int) hostmongo.ApplicationConnections {
	return hostmongo.ApplicationConnections{ReplicaSet: s.ReplicaSet, Node: s.Node, User: s.User, AuthDB: "admin", Active: active, Idle: idle, StartedAt: at, ObservedAt: at}
}
func TestApplicationGraceHistoryPersistsRecentUseAcrossRestart(t *testing.T) {
	for _, idle := range []bool{false, true} {
		root, scope, start := graceHistoryFixture(t)
		ctx := context.Background()
		h, err := readApplicationGraceHistory(ctx, root, scope, start)
		if err != nil {
			t.Fatal(err)
		}
		if ok, used, err := h.eligibility(ctx, root, start); err != nil || ok || used {
			t.Fatal("empty history authorized", err)
		}
		c := graceHistorySample(scope, start, 1, 0)
		if idle {
			c.Active, c.Idle = 0, 1
		}
		if err := h.observe(ctx, root, c, start); err != nil {
			t.Fatal(err)
		}
		if ok, used, err := h.eligibility(ctx, root, start); err != nil || ok || !used {
			t.Fatal("positive observation lost", err)
		}
		at := start.Add(5 * time.Minute)
		h, err = readApplicationGraceHistory(ctx, root, scope, at)
		if err != nil {
			t.Fatal("restart", err)
		}
		if err := h.observe(ctx, root, graceHistorySample(scope, at, 0, 0), at); err != nil {
			t.Fatal(err)
		}
		if ok, used, err := h.eligibility(ctx, root, at); err != nil || ok || !used {
			t.Fatal("exact boundary admitted", err)
		}
		at = at.Add(time.Nanosecond)
		if err := h.observe(ctx, root, graceHistorySample(scope, at, 0, 0), at); err != nil {
			t.Fatal(err)
		}
		if ok, used, err := h.eligibility(ctx, root, at); err != nil || !ok || used {
			t.Fatal("quiet period refused", err)
		}
		h, err = readApplicationGraceHistory(ctx, root, scope, at)
		if err != nil {
			t.Fatal(err)
		}
		if ok, _, err := h.eligibility(ctx, root, at.Add(30*time.Second+time.Nanosecond)); err != nil || ok {
			t.Fatal("stale sample admitted", err)
		}
	}
}
func TestApplicationGraceHistoryWarmupAndGap(t *testing.T) {
	root, scope, start := graceHistoryFixture(t)
	ctx := context.Background()
	h, err := readApplicationGraceHistory(ctx, root, scope, start)
	if err != nil {
		t.Fatal(err)
	}
	observe := func(at time.Time) {
		t.Helper()
		if err := h.observe(ctx, root, graceHistorySample(scope, at, 0, 0), at); err != nil {
			t.Fatal(err)
		}
	}
	check := func(at time.Time, want bool) {
		t.Helper()
		if ok, used, err := h.eligibility(ctx, root, at); err != nil || used || ok != want {
			t.Fatal("eligibility", at, ok, used, err)
		}
	}
	observe(start)
	check(start, false)
	observe(start.Add(5 * time.Minute))
	check(start.Add(5*time.Minute), true)
	gap := start.Add(11 * time.Minute)
	observe(gap)
	check(gap, false)
	observe(gap.Add(5 * time.Minute))
	check(gap.Add(5*time.Minute), true)
	if _, _, err := h.eligibility(ctx, root, start); err == nil {
		t.Fatal("clock rollback accepted")
	}
}
func TestApplicationGraceHistoryRejectsInvalidSamplesWithoutWriting(t *testing.T) {
	faults := []string{"user", "node", "replica", "authdb", "negative", "overflow", "too-many", "future", "zone", "slow", "backwards", "cancelled"}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			root, scope, start := graceHistoryFixture(t)
			ctx := context.Background()
			h, err := readApplicationGraceHistory(ctx, root, scope, start)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.observe(ctx, root, graceHistorySample(scope, start, 0, 0), start); err != nil {
				t.Fatal(err)
			}
			at := start.Add(time.Second)
			c := graceHistorySample(scope, at, 0, 0)
			switch fault {
			case "user":
				c.User = "other"
			case "node":
				c.Node = "other.internal"
			case "replica":
				c.ReplicaSet = "other"
			case "authdb":
				c.AuthDB = "other"
			case "negative":
				c.Idle = -1
			case "overflow":
				c.Active = int(^uint(0) >> 1)
				c.Idle = c.Active
			case "too-many":
				c.Active = 10000
				c.Idle = 1
			case "future":
				c.ObservedAt = at.Add(time.Nanosecond)
			case "zone":
				c.ObservedAt = c.ObservedAt.In(time.FixedZone("offset", 3600))
			case "slow":
				c.StartedAt = at.Add(-31 * time.Second)
			case "backwards":
				c.StartedAt = start.Add(-time.Nanosecond)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if h.observe(ctx, root, c, at) == nil {
				t.Fatal("invalid observation accepted")
			}
			if _, err := root.Lstat(graceHistoryName(2)); !os.IsNotExist(err) {
				t.Fatal("refusal wrote record", err)
			}
		})
	}
}
func TestApplicationGraceHistoryRefusesTamperAndPartialRecords(t *testing.T) {
	for _, fault := range []string{"changed", "replaced", "missing", "mode", "directory-mode", "symlink", "unknown", "partial", "gap", "chain", "scope", "duplicate", "unknown-field", "future", "reorder"} {
		t.Run(fault, func(t *testing.T) {
			root, scope, start := graceHistoryFixture(t)
			ctx := context.Background()
			h, err := readApplicationGraceHistory(ctx, root, scope, start)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				at := start.Add(time.Duration(i) * time.Second)
				if err := h.observe(ctx, root, graceHistorySample(scope, at, 0, 0), at); err != nil {
					t.Fatal(err)
				}
			}
			name := graceHistoryName(2)
			raw := h.files[1].data
			switch fault {
			case "changed":
				err = root.WriteFile(name, []byte(`{}`), 0600)
			case "replaced":
				err = root.Rename(name, "saved")
				if err == nil {
					err = root.WriteFile(name, raw, 0600)
				}
			case "missing":
				err = root.Remove(name)
			case "mode":
				err = root.Chmod(name, 0644)
			case "directory-mode":
				err = root.Chmod(".", 0755)
				t.Cleanup(func() { _ = root.Chmod(".", 0700) })
			case "symlink":
				err = root.Rename(name, "saved")
				if err == nil {
					err = root.Symlink("saved", name)
				}
			case "unknown":
				err = root.WriteFile("foreign.json", []byte(`{}`), 0600)
			case "partial":
				err = root.WriteFile(name, []byte(`{"schema":`), 0600)
			case "gap":
				err = root.Rename(name, graceHistoryName(3))
			case "chain", "scope", "future", "reorder":
				r := h.records[1]
				switch fault {
				case "chain":
					r.PreviousSHA256 = strings.Repeat("f", 64)
				case "scope":
					r.Scope.UserID = strings.Repeat("f", 32)
				case "future":
					r.RecordedAt = start.Add(time.Hour)
				case "reorder":
					r.Connections.StartedAt = start.Add(-time.Nanosecond)
				}
				data, e := json.Marshal(r)
				if e != nil {
					t.Fatal(e)
				}
				err = root.WriteFile(name, data, 0600)
			case "duplicate":
				err = root.WriteFile(name, append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"sequence":2}`)...), 0600)
			case "unknown-field":
				err = root.WriteFile(name, append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"foreign":true}`)...), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if h.check(ctx, root) == nil {
				t.Fatal("changed retained journal accepted")
			}
			if fault != "missing" {
				if _, err := readApplicationGraceHistory(ctx, root, scope, start.Add(2*time.Second)); err == nil {
					t.Fatal("malformed journal restored")
				}
			}
			// Deleting a tail by trusted root cannot be detected after restart without
			// an external anchor. Within custody the pinned inventory rejects it; the
			// executor must independently protect and bind the directory and intent.
		})
	}
}
func TestApplicationGraceHistoryScopeIsolation(t *testing.T) {
	root, scope, start := graceHistoryFixture(t)
	ctx := context.Background()
	h, err := readApplicationGraceHistory(ctx, root, scope, start)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.observe(ctx, root, graceHistorySample(scope, start, 1, 0), start); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"authorization", "delegation", "intent", "uuid", "user", "node", "replica"} {
		s := scope
		switch field {
		case "authorization":
			s.AuthorizationSHA256 = strings.Repeat("e", 64)
		case "delegation":
			s.DelegationSHA256 = strings.Repeat("e", 64)
		case "intent":
			s.SchedulingIntentSHA256 = strings.Repeat("e", 64)
		case "uuid":
			s.UserID = strings.Repeat("e", 32)
		case "user":
			s.User = "other"
		case "node":
			s.Node = "other.internal"
		case "replica":
			s.ReplicaSet = "other"
		}
		if _, err := readApplicationGraceHistory(ctx, root, s, start); err == nil {
			t.Fatal("foreign scope reused", field)
		}
	}
}

func TestApplicationGraceHistoryUnknownAndIncompleteFirstWrite(t *testing.T) {
	for _, raw := range []string{"", `{"schema":`, strings.Repeat("x", graceHistoryRecordLimit+1)} {
		root, scope, at := graceHistoryFixture(t)
		if err := root.WriteFile(graceHistoryName(1), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readApplicationGraceHistory(context.Background(), root, scope, at); err == nil {
			t.Fatal("incomplete record accepted")
		}
		got, err := root.ReadFile(graceHistoryName(1))
		if err != nil || string(got) != raw {
			t.Fatal("refusal modified evidence")
		}
	}
}

func TestApplicationGraceHistoryRepeatedSampleKeepsPositiveUse(t *testing.T) {
	root, scope, at := graceHistoryFixture(t)
	ctx := context.Background()
	h, err := readApplicationGraceHistory(ctx, root, scope, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.observe(ctx, root, graceHistorySample(scope, at, 0, 2), at); err != nil {
		t.Fatal(err)
	}
	// A subsequent zero sample at the same clock instant must not overwrite the
	// positive sample, including when the database clock has coarse resolution.
	if err := h.observe(ctx, root, graceHistorySample(scope, at, 0, 0), at); err != nil {
		t.Fatal(err)
	}
	h, err = readApplicationGraceHistory(ctx, root, scope, at)
	if err != nil {
		t.Fatal(err)
	}
	if ok, used, err := h.eligibility(ctx, root, at); err != nil || ok || !used {
		t.Fatal("positive sample erased", err)
	}
}
