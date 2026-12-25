// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
)

// These tests exercise the filesystem/claim authority. The synthetic loaded
// pointer cannot pass StartUnits; real D-Bus dispatch is tested in hostsystemd.
func startAuthorityFixture(t *testing.T) (installFixture, *InstalledEngine, *engineStartAuthority) {
	t.Helper()
	f, installed, _ := loadAuthorityFixture(t)
	loaded := new(hostsystemd.LoadedUnits)
	result := &engineLoadResult{"HostEngineLoadResultV1", f.claim.Digest(), f.staged.files.SHA256(), f.staged.files.RuntimeSHA256(), []hostsystemd.LoadReceipt{unitLoadReceipt(f, 0), unitLoadReceipt(f, 1)}, hostvolume.Receipt{}, false}
	if err := writeStageRecord(f.claim.root, "engine.load.result.json", result); err != nil {
		t.Fatal(err)
	}
	info, err := f.claim.root.Lstat("engine.load.result.json")
	if err != nil {
		t.Fatal(err)
	}
	installed.state.loaded, installed.state.loadResult, installed.state.loadIdentity = loaded, result, info
	a, err := installed.authorizeStart(context.Background(), loaded, result.Volume, result.RuntimeSHA256)
	if err != nil {
		t.Fatal(err)
	}
	return f, installed, a
}
func startIntent(t *testing.T, f installFixture, a *engineStartAuthority) {
	t.Helper()
	if err := a.BeforeStart(context.Background(), f.staged.files.SHA256(), ":1.0", []string{f.staged.files.ContainerdUnitName(), f.staged.files.UnitName()}); err != nil {
		t.Fatal(err)
	}
}
func startReceipt(f installFixture, unit string) hostsystemd.StartReceipt {
	return hostsystemd.StartReceipt{Schema: "HostUnitStartV1", EngineSHA256: f.staged.files.SHA256(), Manager: ":1.0", Unit: unit, JobID: 21, JobPath: "/org/freedesktop/systemd1/job/21", ObservedAt: time.Now().UTC()}
}
func TestEngineStartRecordsOrderedEffectsAndKeepsFence(t *testing.T) {
	f, installed, a := startAuthorityFixture(t)
	startIntent(t, f, a)
	for i, unit := range []string{f.staged.files.ContainerdUnitName(), f.staged.files.UnitName()} {
		if err := a.BeforeUnit(context.Background(), unit); err != nil {
			t.Fatal(err)
		}
		if _, err := f.claim.root.Stat("engine.start." + unit + ".intent.json"); err != nil {
			t.Fatal(err)
		}
		r := startReceipt(f, unit)
		if err := a.RecordQueued(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		// Daemon-created state is expected after dispatch, but the original empty
		// directory verifier must continue rejecting it for install/load callers.
		if i == 0 {
			for _, entry := range installed.state.entries {
				if entry.directory {
					if err := entry.parent.root.WriteFile(filepath.Join(entry.item.name, "runtime-state"), []byte("synthetic"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if installed.Verify(context.Background(), time.Now().UTC()) == nil {
				t.Fatal("pre-start empty-directory proof weakened")
			}
		}
		r.Result, r.RunningVerified, r.MainPID, r.InvocationID = "done", true, 42, strings.Repeat("ab", 16)
		r.ObservedAt = time.Now().UTC()
		if err := a.RecordCompleted(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		if a.RecordCompleted(context.Background(), r) == nil {
			t.Fatal("replayed completion")
		}
		if err := a.Revalidate(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if f.claim.active != engineStartStep {
		t.Fatal("service start released operation fence")
	}
	if _, err := installed.authorizeStart(context.Background(), installed.state.loaded, installed.state.loadResult.Volume, installed.state.loadResult.RuntimeSHA256); err == nil {
		t.Fatal("start retried")
	}
	if _, err := f.claim.root.Stat("engine.start.result.json"); !os.IsNotExist(err) {
		t.Fatal("authority alone invented final success")
	}
}
func TestEngineStartRefusesInvalidBindingAndTamperedLoadRecord(t *testing.T) {
	for _, mode := range []string{"manager", "units", "digest", "record bytes", "record mode", "replacement", "active", "expired", "unit file", "preexisting result"} {
		t.Run(mode, func(t *testing.T) {
			f, installed, a := startAuthorityFixture(t)
			digest, manager := f.staged.files.SHA256(), ":1.0"
			units := []string{f.staged.files.ContainerdUnitName(), f.staged.files.UnitName()}
			var err error
			switch mode {
			case "manager":
				manager = ":1.7"
			case "units":
				units[0], units[1] = units[1], units[0]
			case "digest":
				digest = strings.Repeat("0", 64)
			case "record bytes":
				err = f.claim.root.WriteFile("engine.load.result.json", []byte("{}"), 0600)
			case "record mode":
				err = f.claim.root.Chmod("engine.load.result.json", 0644)
			case "replacement":
				data, readErr := f.claim.root.ReadFile("engine.load.result.json")
				if readErr != nil {
					t.Fatal(readErr)
				}
				err = f.claim.root.Rename("engine.load.result.json", "original-load.json")
				if err == nil {
					err = f.claim.root.WriteFile("engine.load.result.json", data, 0600)
				}
			case "active":
				f.claim.active = "another-step"
			case "expired":
				f.claim.record.Request.ExpiresAt = time.Now().Add(-time.Second)
			case "unit file":
				err = os.Chmod(filepath.Join(f.units, f.staged.files.UnitName()), 0644)
			case "preexisting result":
				err = f.claim.root.WriteFile("engine.start.result.json", []byte("existing"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if a.BeforeStart(context.Background(), digest, manager, units) == nil {
				t.Fatal("unsafe start admitted")
			}
			if _, err := f.claim.root.Stat("engine.start.intent.json"); !os.IsNotExist(err) {
				t.Fatal("refusal persisted intent")
			}
			if !installed.state.startAttempted {
				t.Fatal("attempt not fenced")
			}
		})
	}
}
func TestEngineStartRequiresUnitIntentAndExactQueuedOutcome(t *testing.T) {
	for _, mode := range []string{"no unit intent", "order", "job path", "manager", "digest", "schema", "early time", "future time", "premature running", "unverified process", "job changed", "failed job"} {
		t.Run(mode, func(t *testing.T) {
			f, _, a := startAuthorityFixture(t)
			startIntent(t, f, a)
			unit := f.staged.files.ContainerdUnitName()
			if mode != "no unit intent" {
				if err := a.BeforeUnit(context.Background(), unit); err != nil {
					t.Fatal(err)
				}
			}
			r := startReceipt(f, unit)
			completed := false
			switch mode {
			case "order":
				r.Unit = f.staged.files.UnitName()
			case "job path":
				r.JobPath = "/org/freedesktop/systemd1/job/021"
			case "manager":
				r.Manager = ":1.7"
			case "digest":
				r.EngineSHA256 = strings.Repeat("0", 64)
			case "schema":
				r.Schema = "unknown"
			case "early time":
				r.ObservedAt = time.Time{}
			case "future time":
				r.ObservedAt = time.Now().UTC().Add(time.Hour)
			case "premature running":
				r.RunningVerified = true
			case "unverified process", "job changed", "failed job":
				if err := a.RecordQueued(context.Background(), r); err != nil {
					t.Fatal(err)
				}
				completed = true
				r.Result = "done"
				if mode == "unverified process" {
					r.MainPID = 42
				}
				if mode == "job changed" {
					r.JobID = 22
					r.JobPath = "/org/freedesktop/systemd1/job/22"
				}
				if mode == "failed job" {
					r.Result = "failed"
				}
			}
			err := a.record(context.Background(), r, completed)
			if mode == "failed job" {
				if err != nil {
					t.Fatal(err)
				}
				if a.BeforeUnit(context.Background(), f.staged.files.UnitName()) == nil {
					t.Fatal("continued after failed job")
				}
			} else if err == nil {
				t.Fatal("forged or out-of-order receipt admitted")
			}
		})
	}
}
func TestEngineStartPreservesCompletionAfterExpiryButCannotContinue(t *testing.T) {
	f, _, a := startAuthorityFixture(t)
	startIntent(t, f, a)
	unit := f.staged.files.ContainerdUnitName()
	if err := a.BeforeUnit(context.Background(), unit); err != nil {
		t.Fatal(err)
	}
	r := startReceipt(f, unit)
	if err := a.RecordQueued(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	f.claim.record.Request.ExpiresAt = time.Now().Add(-time.Second)
	r.Result, r.RunningVerified, r.MainPID, r.InvocationID = "done", true, 42, strings.Repeat("ab", 16)
	if err := a.RecordCompleted(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if a.Revalidate(context.Background()) == nil || a.BeforeUnit(context.Background(), f.staged.files.UnitName()) == nil {
		t.Fatal("expired approval continued startup")
	}
	if _, err := f.claim.root.Stat("engine.start." + unit + ".completed.json"); err != nil {
		t.Fatal("lost observed effect", err)
	}
	if f.claim.active != engineStartStep {
		t.Fatal("expired operation released")
	}
}
func TestEngineStartRuntimeGateRefusesMissingProof(t *testing.T) {
	a := &runtimeStartAuthority{}
	if a.BeforeStart(context.Background(), "", "", nil) == nil || a.Revalidate(context.Background()) == nil {
		t.Fatal("missing runtime reached start authority")
	}
}
