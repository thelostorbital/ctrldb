// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func TestEngineObservationRequiresOriginalStartAndUntamperedResult(t *testing.T) {
	for _, fault := range []string{"", "foreign running handle", "record bytes", "record mode", "replacement", "active step"} {
		t.Run(fault, func(t *testing.T) {
			f, installed, _ := startAuthorityFixture(t)
			running := new(hostsystemd.RunningUnits)
			installed.state.running = running
			data := []byte(`{"schema":"synthetic-start-evidence"}`)
			if err := f.claim.root.WriteFile("engine.start.result.json", data, 0600); err != nil {
				t.Fatal(err)
			}
			info, err := f.claim.root.Lstat("engine.start.result.json")
			if err != nil {
				t.Fatal(err)
			}
			installed.state.startIdentity = info
			installed.state.startResult = data
			switch fault {
			case "foreign running handle":
				running = new(hostsystemd.RunningUnits)
			case "record bytes":
				err = f.claim.root.WriteFile("engine.start.result.json", []byte(`{}`), 0600)
			case "record mode":
				err = f.claim.root.Chmod("engine.start.result.json", 0644)
			case "replacement":
				err = f.claim.root.Rename("engine.start.result.json", "original-start.json")
				if err == nil {
					err = f.claim.root.WriteFile("engine.start.result.json", data, 0600)
				}
			case "active step":
				f.claim.active = "other-step"
			}
			if err != nil {
				t.Fatal(err)
			}
			err = installed.verifyStartedLocked(context.Background(), running)
			if (err == nil) != (fault == "") {
				t.Fatal("incorrect original-start binding result", fault, err)
			}
			if fault != "" {
				observation, err := installed.ObserveEngine(context.Background(), running)
				if err == nil || observation != nil {
					t.Fatal("invalid start reached native observation")
				}
				if _, err := f.claim.root.Stat("engine.observe.intent.json"); !os.IsNotExist(err) {
					t.Fatal("refusal wrote intent")
				}
			}
		})
	}
}
func TestEngineObservationCloseIsSafeAfterPartialFailure(t *testing.T) {
	var empty *EngineObservation
	empty.Close()
	observation := new(EngineObservation)
	observation.Close()
	observation.Close()
	if observation.Revalidate(context.Background()) == nil {
		t.Fatal("empty closed observation accepted")
	}
}

func TestEngineObservationRefusesRepeatedAttemptBeforeNativeReads(t *testing.T) {
	f, installed, _ := startAuthorityFixture(t)
	running := new(hostsystemd.RunningUnits)
	data := []byte(`{"schema":"synthetic-start-evidence"}`)
	if err := f.claim.root.WriteFile("engine.start.result.json", data, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := f.claim.root.Lstat("engine.start.result.json")
	if err != nil {
		t.Fatal(err)
	}
	installed.state.running = running
	installed.state.startIdentity = info
	installed.state.startResult = data
	if err := installed.verifyStartedLocked(context.Background(), running); err != nil {
		t.Fatal(err)
	}
	installed.state.observeAttempted = true
	if observed, err := installed.ObserveEngine(context.Background(), running); err == nil || observed != nil {
		t.Fatal("repeated observation accepted")
	}
	if _, err := f.claim.root.Stat("engine.observe.intent.json"); !os.IsNotExist(err) {
		t.Fatal("repeated attempt wrote intent")
	}
}

func TestEngineObservationRecordMustRemainOriginal(t *testing.T) {
	for _, fault := range []string{"", "bytes", "mode", "replacement", "symlink", "missing"} {
		t.Run(fault, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			const name = "engine.observe.result.json"
			expected := []byte(`{"schema":"HostEngineObservationResultV1","readyForJobs":false}`)
			if err := root.WriteFile(name, expected, 0600); err != nil {
				t.Fatal(err)
			}
			identity, err := root.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "bytes":
				err = root.WriteFile(name, []byte(`{}`), 0600)
			case "mode":
				err = root.Chmod(name, 0644)
			case "replacement", "symlink":
				err = root.Rename(name, "original.json")
				if err == nil {
					if fault == "replacement" {
						err = root.WriteFile(name, expected, 0600)
					} else {
						err = root.Symlink("original.json", name)
					}
				}
			case "missing":
				err = root.Remove(name)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyEngineRecord(root, name, expected, identity); (err == nil) != (fault == "") {
				t.Fatal("incorrect observation record custody", fault, err)
			}
		})
	}
}
