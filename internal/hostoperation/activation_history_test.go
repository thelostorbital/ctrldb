// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func activationHistoryFixture(t *testing.T) (*os.Root, *SignedBootAuthorization, time.Time) {
	t.Helper()
	root, pin, at, _ := enrolledBootFixture(t)
	proof, _, err := loadEnrolledBoot(root, pin, at)
	if err != nil {
		t.Fatal(err)
	}
	units, err := grantAutomation(proof.Configuration(), pin)
	if err != nil {
		t.Fatal(err)
	}
	r := hostsystemd.AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: units.SHA256(), Manager: ":1.42", Written: []string{}, Changes: []hostsystemd.UnitFileChange{}, Started: []string{}, ObservedAt: at}
	record := func(name string) {
		t.Helper()
		if err := writeStageRecord(root, name, activationAutomationRecord{"HostActivationAutomationV1", proof.grant.ClaimSHA256, proof.SHA256(), r}); err != nil {
			t.Fatal(err)
		}
	}
	record("activation.automation.intent.json")
	r.Written = units.Names()
	record("activation.automation.01.json")
	for _, name := range units.Enabled() {
		dir := "timers.target.wants"
		if strings.HasSuffix(name, "-boot.service") {
			dir = "multi-user.target.wants"
		}
		r.Changes = append(r.Changes, hostsystemd.UnitFileChange{Type: "symlink", Source: filepath.Join("/etc/systemd/system", name), Path: filepath.Join("/etc/systemd/system", dir, name)})
	}
	slices.SortFunc(r.Changes, func(a, b hostsystemd.UnitFileChange) int { return strings.Compare(a.Path, b.Path) })
	r.ReplyAccepted = true
	record("activation.automation.02.json")
	r.Started = units.Timers()
	record("activation.automation.03.json")
	r.Verified = true
	record("activation.automation.04.json")
	if err := writeStageRecord(root, activationBootName, activationBootRecord{"HostActivationBootV1", proof.grant.ClaimSHA256, proof.SHA256(), priorBootID, at}); err != nil {
		t.Fatal(err)
	}
	return root, proof, at
}

func TestActivationHistoryRequiresCompleteOriginalJournal(t *testing.T) {
	for _, fault := range []string{"none", "missing", "extra", "unknown field", "duplicate field", "claim", "grant", "early verified", "wrong link", "writable", "symlink", "boot missing", "boot id", "boot extra"} {
		t.Run(fault, func(t *testing.T) {
			root, proof, at := activationHistoryFixture(t)
			name := "activation.automation.02.json"
			raw, err := root.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			var r activationAutomationRecord
			_ = json.Unmarshal(raw, &r)
			switch fault {
			case "missing":
				if err := root.Remove(name); err != nil {
					t.Fatal(err)
				}
			case "extra":
				if err := writeEnrollmentFile(root, "activation.automation.05.json", raw); err != nil {
					t.Fatal(err)
				}
			case "unknown field":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "duplicate field":
				raw = append([]byte(`{"schema":"HostActivationAutomationV1",`), raw[1:]...)
			case "claim":
				r.ClaimSHA256 = strings.Repeat("f", 64)
				raw, _ = json.Marshal(r)
			case "grant":
				r.AuthorizationSHA256 = strings.Repeat("f", 64)
				raw, _ = json.Marshal(r)
			case "early verified":
				r.Receipt.Verified = true
				raw, _ = json.Marshal(r)
			case "wrong link":
				r.Receipt.Changes[0].Source = "/foreign/unit"
				raw, _ = json.Marshal(r)
			case "writable":
				if err := root.Chmod(name, 0666); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := root.Rename(name, "saved-record"); err != nil {
					t.Fatal(err)
				}
				if err := root.Symlink("saved-record", name); err != nil {
					t.Fatal(err)
				}
			case "boot missing":
				if err := root.Remove(activationBootName); err != nil {
					t.Fatal(err)
				}
			case "boot extra":
				if err := root.WriteFile("activation.boot.extra.json", []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "boot id":
				bootRaw, err := root.ReadFile(activationBootName)
				if err != nil {
					t.Fatal(err)
				}
				var boot activationBootRecord
				if json.Unmarshal(bootRaw, &boot) != nil {
					t.Fatal("invalid fixture")
				}
				boot.BootID = "00000000"
				changed, _ := json.Marshal(boot)
				if err := root.WriteFile(activationBootName, changed, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if slices.Contains([]string{"unknown field", "duplicate field", "claim", "grant", "early verified", "wrong link"}, fault) {
				if err := root.WriteFile(name, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			history, err := readActivationHistory(root, proof, at.Add(time.Hour))
			activated, enrollment, bound, activatedErr := loadActivatedBoot(root, proof.SessionKeySHA256(), at.Add(time.Hour))
			if fault == "none" {
				if activatedErr != nil || activated == nil || len(enrollment) != 7 || bound.revalidate(root) != nil || activated.InstallableAt(at.Add(time.Hour)) {
					t.Fatal("complete historical activation not bound", activatedErr)
				}
			} else if activatedErr != errBootAuthorization || activated != nil || enrollment != nil || bound.records != nil {
				t.Fatal("partial activation reached boot prerequisites")
			}

			if fault == "none" {
				if err != nil || history.revalidate(root) != nil {
					t.Fatal("complete historical activation refused", err)
				}
				if err := root.Rename(name, "saved-record"); err != nil {
					t.Fatal(err)
				}
				if err := writeEnrollmentFile(root, name, raw); err != nil {
					t.Fatal(err)
				}
				if history.revalidate(root) == nil {
					t.Fatal("same bytes replacement accepted")
				}
			} else if err != errActivation || history.records != nil {
				t.Fatal("incomplete or changed activation accepted", err)
			}
		})
	}
}
