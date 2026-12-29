// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"os"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// These are filesystem tests, not a way to manufacture native authority.
func TestApplicationRotationRetirementJournalIsCreateOnlyAndPinned(t *testing.T) {
	for _, fault := range []string{"none", "changed", "replaced", "missing", "mode", "symlink", "unknown", "partial", "replay", "gap", "secret"} {
		t.Run(fault, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			}()
			if err := (*rotationRetirementState)(nil).check(root); err != nil {
				t.Fatal(err)
			}
			p := &rotationRetirementState{}
			if p.write(root, 1, map[string]string{"stage": "later"}) == nil {
				t.Fatal("out of order stage accepted")
			}
			if fault == "secret" {
				secret, err := host.NewDatabasePassword()
				if err != nil {
					t.Fatal(err)
				}
				if p.write(root, 0, secret) == nil {
					t.Fatal("credential persisted")
				}
				if _, err := root.Lstat(rotationRetirementNames[0]); !os.IsNotExist(err) {
					t.Fatal("failed encoding created intent")
				}
				return
			}
			if fault == "partial" {
				if root.WriteFile(rotationRetirementNames[0], []byte(`{"schema":`), 0600) != nil {
					t.Fatal("partial fixture")
				}
				if p.write(root, 0, map[string]string{"stage": "intent"}) == nil || (*rotationRetirementState)(nil).check(root) == nil {
					t.Fatal("partial intent replayed")
				}
				return
			}
			if p.write(root, 0, map[string]string{"stage": "intent"}) != nil {
				t.Fatal("intent")
			}
			before := bytes.Clone(p.files[0].data)
			if p.write(root, 0, map[string]string{"stage": "replacement"}) == nil {
				t.Fatal("intent overwritten")
			}
			if fault == "replay" {
				if (&rotationRetirementState{}).write(root, 0, map[string]string{"stage": "retry"}) == nil {
					t.Fatal("fresh handle replayed intent")
				}
			}
			for i := 1; i < len(rotationRetirementNames); i++ {
				if p.write(root, i, map[string]int{"stage": i}) != nil {
					t.Fatal("ordered stage", i)
				}
			}
			if (*rotationRetirementState)(nil).check(root) == nil {
				t.Fatal("completed local records became fresh authority")
			}
			switch fault {
			case "changed":
				err = root.WriteFile(rotationRetirementNames[0], []byte(`{}`), 0600)
			case "replaced":
				err = root.Rename(rotationRetirementNames[0], "saved.json")
				if err == nil {
					err = root.WriteFile(rotationRetirementNames[0], before, 0600)
				}
			case "missing":
				err = root.Remove(rotationRetirementNames[0])
			case "mode":
				err = root.Chmod(rotationRetirementNames[0], 0644)
			case "symlink":
				err = root.Rename(rotationRetirementNames[0], "saved.json")
				if err == nil {
					err = root.Symlink("saved.json", rotationRetirementNames[0])
				}
			case "unknown":
				err = root.WriteFile("application-retirement.foreign.json", []byte(`{}`), 0600)
			case "gap":
				p.files[1] = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			err = p.check(root)
			if fault == "none" || fault == "replay" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("changed journal accepted")
			}
		})
	}
}

func TestApplicationRotationRetirementJournalKeepsPublicationInventoryClosed(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	preparation := &rotationPreparationState{}
	for i := range rotationPreparationNames {
		if preparation.write(root, i, map[string]int{"stage": i}) != nil {
			t.Fatal("preparation")
		}
	}
	retirement := &rotationRetirementState{}
	if retirement.check(root) != nil {
		t.Fatal("publication confused with retirement")
	}
	for i := range rotationRetirementNames {
		if retirement.write(root, i, map[string]int{"stage": i}) != nil {
			t.Fatal("retirement")
		}
	}
	if preparation.check(root) != nil || retirement.check(root) != nil {
		t.Fatal("independent retained inventories refused")
	}
	if (*rotationRetirementState)(nil).check(root) == nil {
		t.Fatal("completed retirement restored authority")
	}
	if root.WriteFile("application-rotation.foreign.json", []byte("{}"), 0600) != nil {
		t.Fatal("foreign fixture")
	}
	if preparation.check(root) == nil {
		t.Fatal("retirement loosened publication inventory")
	}
}
