// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func loadAuthorityFixture(t *testing.T) (installFixture, *InstalledEngine, *engineLoadAuthority) {
	t.Helper()
	f := newInstallFixture(t)
	installed, err := f.install(context.Background(), emptyNamespace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(installed.Close)
	authority, err := installed.authorizeLoad(context.Background(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	return f, installed, authority
}
func unitLoadReceipt(f installFixture, index int) hostsystemd.LoadReceipt {
	name := f.staged.files.ContainerdUnitName()
	if index == 1 {
		name = f.staged.files.UnitName()
	}
	label := strings.NewReplacer("-", "_2d", ".", "_2e").Replace(name)
	return hostsystemd.LoadReceipt{Schema: "HostUnitLoadV1", EngineSHA256: f.staged.files.SHA256(), Manager: ":1.0", Unit: name, ObjectPath: "/org/freedesktop/systemd1/unit/" + label, Referenced: true, SettingsVerified: true, ObservedAt: time.Now().UTC()}
}
func TestEngineLoadAuthorityRequiresDurableIntentAndOrderedBoundResults(t *testing.T) {
	f, installed, a := loadAuthorityFixture(t)
	first := unitLoadReceipt(f, 0)
	if a.RecordLoaded(context.Background(), first) == nil {
		t.Fatal("receipt accepted before intent")
	}
	if err := a.BeforeLoad(context.Background(), f.staged.files.SHA256(), ":1.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.claim.root.Stat("engine.load.intent.json"); err != nil {
		t.Fatal("intent not durable")
	}
	for index := 0; index < 2; index++ {
		r := unitLoadReceipt(f, index)
		if err := a.RecordLoaded(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		data, err := f.claim.root.ReadFile("engine.load." + r.Unit + ".json")
		var saved struct {
			Schema  string
			Receipt hostsystemd.LoadReceipt
		}
		if err != nil || json.Unmarshal(data, &saved) != nil || saved.Schema != "HostEngineLoadedUnitV1" || saved.Receipt != r {
			t.Fatal("lost bound provider result")
		}
	}
	if a.BeforeLoad(context.Background(), f.staged.files.SHA256(), ":1.0") == nil {
		t.Fatal("reused load intent")
	}
	if a.RecordLoaded(context.Background(), unitLoadReceipt(f, 0)) == nil {
		t.Fatal("replayed unit receipt")
	}
	copy := *installed
	if _, err := copy.authorizeLoad(context.Background(), f.now); err == nil {
		t.Fatal("copied installation acquired a second authority")
	}
	if _, err := f.claim.root.Stat("engine.load.result.json"); !os.IsNotExist(err) {
		t.Fatal("authority invented completed effective-unit verification")
	}
}
func TestEngineLoadAuthorityRefusesStaleOrAmbiguousStateBeforeIntent(t *testing.T) {
	for _, mode := range []string{"digest", "manager", "canceled", "closed", "expired", "orphan result", "orphan receipt", "active"} {
		t.Run(mode, func(t *testing.T) {
			f, installed, a := loadAuthorityFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			digest, manager := f.staged.files.SHA256(), ":1.0"
			switch mode {
			case "digest":
				digest = strings.Repeat("0", 64)
			case "manager":
				manager = "org.freedesktop.systemd1"
			case "canceled":
				cancel()
			case "closed":
				installed.Close()
			case "expired":
				f.claim.record.Request.ExpiresAt = time.Now().Add(-time.Second)
			case "orphan result":
				if err := f.claim.root.WriteFile("engine.load.result.json", []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "orphan receipt":
				if err := f.claim.root.WriteFile("engine.load."+f.staged.files.UnitName()+".json", []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "active":
				f.claim.active = "mdb-rs-init"
			}
			if a.BeforeLoad(ctx, digest, manager) == nil {
				t.Fatal("unsafe load authority admitted")
			}
			if _, err := f.claim.root.Stat("engine.load.intent.json"); !os.IsNotExist(err) {
				t.Fatal("refusal wrote intent")
			}
			if a.BeforeLoad(context.Background(), f.staged.files.SHA256(), ":1.0") == nil {
				t.Fatal("retried refused authority")
			}
		})
	}
}
func TestEngineLoadAuthorityRejectsForgedReceiptBindings(t *testing.T) {
	for _, mode := range []string{"schema", "digest", "manager", "order", "object", "time", "timezone", "flags"} {
		t.Run(mode, func(t *testing.T) {
			f, _, a := loadAuthorityFixture(t)
			if err := a.BeforeLoad(context.Background(), f.staged.files.SHA256(), ":1.0"); err != nil {
				t.Fatal(err)
			}
			r := unitLoadReceipt(f, 0)
			switch mode {
			case "schema":
				r.Schema = "Unknown"
			case "digest":
				r.EngineSHA256 = strings.Repeat("0", 64)
			case "manager":
				r.Manager = ":1.9"
			case "order":
				r = unitLoadReceipt(f, 1)
			case "object":
				r.ObjectPath = "/foreign/unit"
			case "time":
				r.ObservedAt = time.Time{}
			case "timezone":
				r.ObservedAt = r.ObservedAt.In(time.FixedZone("foreign", 3600))
			case "flags":
				r.Referenced = false
			}
			if a.RecordLoaded(context.Background(), r) == nil {
				t.Fatal("forged unit receipt admitted")
			}
			if _, err := f.claim.root.Stat("engine.load." + r.Unit + ".json"); !os.IsNotExist(err) {
				t.Fatal("forged receipt persisted")
			}
		})
	}
}
func TestEngineLoadAuthorityPreservesKnownPartialOutcomeAfterCancellation(t *testing.T) {
	f, _, a := loadAuthorityFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.BeforeLoad(ctx, f.staged.files.SHA256(), ":1.0"); err != nil {
		t.Fatal(err)
	}
	cancel()
	r := unitLoadReceipt(f, 0)
	r.Referenced = false
	r.SettingsVerified = false
	if err := a.RecordLoaded(context.WithoutCancel(ctx), r); err != nil {
		t.Fatal(err)
	}
	if a.RecordLoaded(context.Background(), unitLoadReceipt(f, 1)) == nil {
		t.Fatal("continued after incomplete first unit")
	}
	if _, err := f.claim.root.Stat("engine.load." + r.Unit + ".json"); err != nil {
		t.Fatal("known partial unit evidence lost")
	}
}
func TestEngineLoadDefinitionsRejectsZeroNamespaceBeforeAuthority(t *testing.T) {
	f := newInstallFixture(t)
	installed, err := f.install(context.Background(), emptyNamespace)
	if err != nil {
		t.Fatal(err)
	}
	defer installed.Close()
	if _, err := installed.LoadDefinitions(context.Background(), hostsystemd.Namespace{}); err == nil {
		t.Fatal("zero namespace admitted")
	}
	if installed.state.loadAttempted {
		t.Fatal("unbound namespace consumed real authority")
	}
}

func TestEngineLoadRevalidationChecksCurrentClaimAndInstallation(t *testing.T) {
	for _, mode := range []string{"claim", "release", "file", "active", "closed", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f, installed, a := loadAuthorityFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if a.Revalidate(ctx) == nil {
				t.Fatal("revalidation before intent accepted")
			}
			if err := a.BeforeLoad(ctx, f.staged.files.SHA256(), ":1.0"); err != nil {
				t.Fatal(err)
			}
			if err := a.Revalidate(ctx); err != nil {
				t.Fatal(err)
			}
			var err error
			switch mode {
			case "claim":
				err = f.claim.root.Chmod(claimName, 0644)
			case "release":
				err = f.claim.root.Remove("bin")
			case "file":
				err = os.Chmod(filepath.Join(f.units, f.staged.files.UnitName()), 0644)
			case "active":
				f.claim.active = "mdb-rs-init"
			case "closed":
				installed.Close()
			case "canceled":
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if a.Revalidate(ctx) == nil {
				t.Fatal("changed operation still authorized manager mutation")
			}
		})
	}
}

func TestRuntimeLoadGateRejectsAbsentProofBeforeIntent(t *testing.T) {
	authority := &runtimeLoadAuthority{}
	if authority.BeforeLoad(context.Background(), "", "") == nil || authority.Revalidate(context.Background()) == nil {
		t.Fatal("missing runtime proof reached load authority")
	}
}
