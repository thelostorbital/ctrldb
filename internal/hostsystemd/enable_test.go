// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
)

type enableBus struct {
	enabled bool
	calls   int
	fault   string
	cancel  context.CancelFunc
}

func (e *enableBus) reply(t *testing.T, b *fakeBus, r, m *dbus.Message) *dbus.Message {
	t.Helper()
	e.calls++
	if len(r.Body) != 3 {
		t.Fatal("invalid enable arity")
	}
	names, ok := r.Body[0].([]string)
	if len(r.Body) != 3 || !ok || !slices.Equal(names, []string{b.definitions.files.UnitName()}) || r.Body[1] != false || r.Body[2] != false {
		t.Fatal("enable must be persistent, exact and never force replacement")
	}
	if e.fault == "denied" {
		m.Type = dbus.TypeError
		m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
		m.Headers[dbus.FieldErrorName] = dbus.MakeVariant(busName + ".Error.AccessDenied")
		m.Body = []any{"synthetic-sensitive-error"}
	} else {
		link := engineBootLink(b.definitions.directory, names[0])
		if err := os.MkdirAll(filepath.Dir(link.Path), 0755); err != nil {
			t.Fatal(err)
		}
		if e.fault != "missing link" {
			target := link.Source
			if e.fault == "wrong link" {
				target = "/foreign/engine.service"
			}
			if err := os.Symlink(target, link.Path); err != nil {
				t.Fatal(err)
			}
		}
		e.enabled = true
		m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
		m.Body = []any{true, []UnitFileChange{link}}
		switch e.fault {
		case "lost reply":
			return nil
		case "extra change":
			m.Body[1] = []UnitFileChange{link, link}
		case "no install info":
			m.Body[0] = false
		case "wrong change":
			link.Type = "unlink"
			m.Body[1] = []UnitFileChange{link}
		case "malformed reply":
			m.Body = []any{"synthetic-sensitive-error"}
		case "restarted":
			b.startup.running[names[0]]++
		case "source replaced":
			if err := os.Rename(link.Source, link.Source+".original"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(link.Source, b.definitions.files.ServiceUnit(), 0400); err != nil {
				t.Fatal(err)
			}
		}
	}
	if e.cancel != nil {
		e.cancel()
	}
	m.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(m.Body...))
	return m
}

type enableJournal struct {
	bus                        *fakeBus
	fault                      string
	intents, results, verified []BootEnableReceipt
}

func (j *enableJournal) BeforeEnable(_ context.Context, r BootEnableReceipt) error {
	j.intents = append(j.intents, r)
	if j.fault == "intent" {
		return errors.New("refused")
	}
	if r.Schema != "HostEngineBootEnableV1" || r.EngineSHA256 != j.bus.definitions.files.SHA256() || r.Manager != j.bus.owner || r.Unit != j.bus.definitions.files.UnitName() || r.Dispatched || r.ReplyAccepted || r.EnabledVerified {
		return errors.New("invalid intent")
	}
	if j.fault == "source drift" {
		if err := os.Rename(r.Change.Source, r.Change.Source+".original"); err != nil {
			return err
		}
		if err := os.WriteFile(r.Change.Source, j.bus.definitions.files.ServiceUnit(), 0400); err != nil {
			return err
		}
	}
	if j.fault == "drift" {
		j.bus.mu.Lock()
		j.bus.startup.running[r.Unit]++
		j.bus.mu.Unlock()
	}
	return nil
}
func (j *enableJournal) Revalidate(ctx context.Context) error {
	if j.fault == "authority" {
		return errors.New("refused")
	}
	return ctx.Err()
}
func (j *enableJournal) RecordEnableResult(ctx context.Context, r BootEnableReceipt) error {
	if ctx.Err() != nil {
		return errors.New("result context canceled")
	}
	j.results = append(j.results, r)
	if j.fault == "result" {
		return errors.New("disk full")
	}
	return nil
}
func (j *enableJournal) RecordBootVerified(_ context.Context, r BootEnableReceipt) error {
	j.verified = append(j.verified, r)
	if j.fault == "verified" {
		return errors.New("disk full")
	}
	return nil
}
func enableFixture(t *testing.T) (*RunningUnits, *fakeBus, *enableJournal) {
	t.Helper()
	l, b, j := startupFixture(t)
	r, err := l.StartUnits(context.Background(), j)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.boot = &enableBus{}
	b.mu.Unlock()
	return r, b, &enableJournal{bus: b}
}
func TestEnableAtBootPreservesOriginalRunningInvocations(t *testing.T) {
	r, b, j := enableFixture(t)
	enabled, receipt, err := r.EnableAtBoot(context.Background(), j)
	if err != nil {
		t.Fatal(err)
	}
	defer enabled.Close()
	if !receipt.Dispatched || !receipt.ReplyAccepted || !receipt.EnabledVerified || len(j.intents) != 1 || len(j.results) != 1 || len(j.verified) != 1 || j.results[0].EnabledVerified || !j.verified[0].EnabledVerified {
		t.Fatal("missing durable transition")
	}
	if enabled.Revalidate(context.Background()) != nil {
		t.Fatal("enabled proof invalid")
	}
	if r.Revalidate(context.Background()) == nil {
		t.Fatal("enabled host reused disabled bootstrap state")
	}
	copy := *r
	if _, _, err := copy.EnableAtBoot(context.Background(), j); err == nil {
		t.Fatal("copied handle replayed enable")
	}
	b.mu.Lock()
	if b.boot.calls != 1 || len(b.startup.starts) != 2 {
		t.Error("enable repeated or restarted units")
	}
	b.startup.running[b.definitions.files.UnitName()]++
	b.mu.Unlock()
	if enabled.Revalidate(context.Background()) == nil {
		t.Fatal("restarted daemon retained original proof")
	}
}
func TestEnableAtBootRefusesBeforeMutation(t *testing.T) {
	for _, fault := range []string{"intent", "authority", "drift", "source drift", "existing link", "directory symlink", "writable directory", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			r, b, j := enableFixture(t)
			j.fault = fault
			directory := filepath.Join(b.definitions.directory, "multi-user.target.wants")
			switch fault {
			case "existing link":
				if err := os.Mkdir(directory, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(b.definitions.directory, r.loaded.files.UnitName()), filepath.Join(directory, r.loaded.files.UnitName())); err != nil {
					t.Fatal(err)
				}
			case "directory symlink":
				if err := os.Symlink(t.TempDir(), directory); err != nil {
					t.Fatal(err)
				}
			case "writable directory":
				if err := os.Mkdir(directory, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(directory, 0777); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if e, _, err := r.EnableAtBoot(ctx, j); err == nil || e != nil {
				t.Fatal("invalid admission accepted")
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.boot.calls != 0 {
				t.Fatal("refusal mutated host")
			}
		})
	}
}
func TestEnableAtBootPreservesUncertainEffectsWithoutRetry(t *testing.T) {
	for _, fault := range []string{"denied", "lost reply", "missing link", "wrong link", "extra change", "no install info", "wrong change", "malformed reply", "restarted", "source replaced", "result", "verified", "canceled after dispatch"} {
		t.Run(fault, func(t *testing.T) {
			r, b, j := enableFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			j.fault = fault
			b.mu.Lock()
			b.boot.fault = fault
			if fault == "canceled after dispatch" {
				b.boot.cancel = cancel
			}
			b.mu.Unlock()
			enabled, receipt, err := r.EnableAtBoot(ctx, j)
			if err == nil || enabled != nil || !receipt.Dispatched {
				t.Fatal("failed enable accepted or dispatch lost")
			}
			if len(j.results) != 1 || !j.results[0].Dispatched {
				t.Fatal("ambiguous result not recorded")
			}
			if _, _, err := r.EnableAtBoot(context.Background(), j); err == nil {
				t.Fatal("failed attempt retried")
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.boot.calls != 1 || len(b.startup.starts) != 2 {
				t.Fatal("unexpected repeated mutation")
			}
			for _, method := range b.calls {
				if slices.Contains([]string{"DisableUnitFiles", "StopUnit", "RestartUnit", "Reload"}, method) {
					t.Fatal("unsafe compensation", method)
				}
			}
		})
	}
}

func TestEnableAtBootConcurrentCopiesDispatchOnce(t *testing.T) {
	r, b, j := enableFixture(t)
	copied := *r
	var wg sync.WaitGroup
	results := make(chan *BootEnabledUnits, 2)
	for _, handle := range []*RunningUnits{r, &copied} {
		wg.Go(func() { e, _, _ := handle.EnableAtBoot(context.Background(), j); results <- e })
	}
	wg.Wait()
	close(results)
	successes := 0
	for e := range results {
		if e != nil {
			successes++
			t.Cleanup(e.Close)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if successes != 1 || b.boot.calls != 1 {
		t.Fatal("concurrent enable was not exclusive", successes, b.boot.calls)
	}
}
func TestEnabledBootProofRefusesLinkAndUnitDrift(t *testing.T) {
	for _, fault := range []string{"missing link", "replaced link", "foreign alias", "unit bytes", "directory permissions"} {
		t.Run(fault, func(t *testing.T) {
			r, b, j := enableFixture(t)
			e, receipt, err := r.EnableAtBoot(context.Background(), j)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			switch fault {
			case "missing link":
				err = os.Remove(receipt.Change.Path)
			case "replaced link":
				err = os.Rename(receipt.Change.Path, receipt.Change.Path+".original")
				if err == nil {
					err = os.Symlink(receipt.Change.Source, receipt.Change.Path)
				}
			case "foreign alias":
				err = os.Symlink(receipt.Change.Source, filepath.Join(b.definitions.directory, "alias.service"))
			case "unit bytes":
				err = os.Chmod(receipt.Change.Source, 0600)
				if err == nil {
					err = os.WriteFile(receipt.Change.Source, []byte("changed"), 0600)
				}
			case "directory permissions":
				err = os.Chmod(filepath.Dir(receipt.Change.Path), 0777)
			}
			if err != nil {
				t.Fatal(err)
			}
			if e.Revalidate(context.Background()) == nil {
				t.Fatal("drift accepted", fault)
			}
		})
	}
}
