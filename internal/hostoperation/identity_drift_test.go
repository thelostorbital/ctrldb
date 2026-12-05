// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Exercise the production metadata parser over HTTP after initial acquisition.
func changingMetadataClient(t *testing.T, changed *atomic.Bool, fault string) *http.Client {
	t.Helper()
	return wireMetadataClient(t, func(w http.ResponseWriter, r *http.Request) {
		values := fixtureMetadataValues()
		if changed.Load() {
			switch fault {
			case "instance":
				values["/computeMetadata/v1/instance/id"] = "9999999999999999999"
			case "attachment":
				values["/computeMetadata/v1/instance/disks/"] = strings.ReplaceAll(values["/computeMetadata/v1/instance/disks/"], "example-data", "foreign-data")
			case "unavailable":
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		w.Header().Set("Metadata-Flavor", "Google")
		if _, err := io.WriteString(w, values[r.URL.Path]); err != nil {
			t.Error(err)
		}
	})
}

func TestEngineInstallRechecksGuestIdentityBeforeAndDuringWrites(t *testing.T) {
	for _, fault := range []string{"instance", "attachment", "unavailable"} {
		for _, when := range []string{"before intent", "before units"} {
			t.Run(fault+"/"+when, func(t *testing.T) {
				f := newInstallFixture(t)
				var changed atomic.Bool
				f.claim.metadata = changingMetadataClient(t, &changed, fault)
				changed.Store(when == "before intent")
				checks := 0
				check := func(context.Context) error {
					checks++
					if checks == 2 {
						changed.Store(true)
					}
					return nil
				}
				if installed, err := f.install(context.Background(), check); err == nil || installed != nil {
					t.Fatal("changed guest identity admitted installation")
				}
				for _, unit := range []string{f.staged.files.ContainerdUnitName(), f.staged.files.UnitName()} {
					if _, err := os.Stat(filepath.Join(f.units, unit)); !os.IsNotExist(err) {
						t.Fatal("identity refusal wrote unit")
					}
				}
				if _, err := f.claim.root.Stat("engine.install.result.json"); !os.IsNotExist(err) {
					t.Fatal("identity refusal invented success")
				}
				_, intentErr := f.claim.root.Stat("engine.install.intent.json")
				if when == "before intent" {
					if !os.IsNotExist(intentErr) {
						t.Fatal("early refusal wrote intent")
					}
				} else {
					if intentErr != nil {
						t.Fatal("lost partial installation intent")
					}
					for _, dir := range []string{f.run, f.state} {
						if _, err := os.Stat(filepath.Join(dir, filepath.Base(f.staged.files.RuntimeDirectory()))); err != nil {
							t.Fatal("lost partial directory evidence")
						}
					}
					changed.Store(false)
					if _, err := f.install(context.Background(), emptyNamespace); err == nil {
						t.Fatal("identity recovery silently retried partial installation")
					}
				}
				if _, err := f.claim.root.Stat(claimName); err != nil {
					t.Fatal("refusal removed durable fence")
				}
			})
		}
	}
}

func TestLoadIdentityDriftBlocksFurtherMutationButPreservesKnownReceipt(t *testing.T) {
	f, _, authority := loadAuthorityFixture(t)
	var changed atomic.Bool
	f.claim.metadata = changingMetadataClient(t, &changed, "attachment")
	if err := authority.BeforeLoad(context.Background(), f.staged.files.SHA256(), ":1.0"); err != nil {
		t.Fatal(err)
	}
	if err := authority.Revalidate(context.Background()); err != nil {
		t.Fatal(err)
	}
	changed.Store(true)
	if authority.Revalidate(context.Background()) == nil {
		t.Fatal("stale attachment check authorized manager mutation")
	}
	receipt := unitLoadReceipt(f, 0)
	receipt.Referenced = false
	receipt.SettingsVerified = false
	if err := authority.RecordLoaded(context.Background(), receipt); err != nil {
		t.Fatal("identity drift prevented saving known partial outcome", err)
	}
	if _, err := f.claim.root.Stat("engine.load." + receipt.Unit + ".json"); err != nil {
		t.Fatal("partial outcome lost")
	}
	if authority.RecordLoaded(context.Background(), unitLoadReceipt(f, 1)) == nil {
		t.Fatal("continued past incomplete first unit")
	}
	if _, err := f.claim.root.Stat("engine.load.result.json"); !os.IsNotExist(err) {
		t.Fatal("invented completed load")
	}
}
