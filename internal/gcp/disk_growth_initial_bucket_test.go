// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestDiskGrowthOriginalInitialBucketsBindHistoricalCreation(t *testing.T) {
	for _, kind := range []string{"control", "audit"} {
		t.Run(kind, func(t *testing.T) {
			var approval control.DeploymentApproval
			var want control.BucketDescriptor
			var raw []byte
			var name string
			if kind == "control" {
				_, _, a, original, record := controlCreationRecordFixture(t)
				approval, want, raw = a, original.original, growthSourceJSON(t, record)
				name = "deployment-storage-admission-" + a.Scope().OperationID + ".creation.json"
			} else {
				_, _, a, original, record := auditCreationRecordFixture(t)
				approval, want, raw = a, original.original, growthSourceJSON(t, record)
				name = "deployment-audit-" + a.Scope().OperationID + ".verified.json"
			}
			path, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil || os.Chmod(path, 0700) != nil {
				t.Fatal("directory fixture")
			}
			dir, err := control.NewStateDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			anchor := growthSourceWrite(t, dir, "anchor.json", struct{ Schema string }{"SyntheticSourceV1"})
			fresh := func() *diskGrowthSource {
				return &diskGrowthSource{directory: dir, filesMu: &sync.Mutex{}, files: map[string][]byte{"anchor.json": anchor}, approval: approval,
					number: "123456789", inputs: provision.HostBootstrapInputs{Project: approval.Scope().Project},
					completion: DeploymentCompletion{CompletedAt: fixedClock().Add(10 * time.Second)}}
			}
			if approval.ValidAt(approval.ValidUntil().Add(time.Hour)) {
				t.Fatal("fixture approval")
			}
			for _, fault := range []string{"none", "missing", "duplicate", "unknown", "scope", "failed", "after completion", "project", "project number", "invalid completion", "unsupported kind", "nil source"} {
				t.Run(fault, func(t *testing.T) {
					s, data, selected := fresh(), bytes.Clone(raw), kind
					switch fault {
					case "duplicate":
						data = append([]byte(`{"Schema":"duplicate",`), data[1:]...)
					case "unknown":
						data = append([]byte(`{"Unknown":true,`), data[1:]...)
					case "scope":
						data = bytes.Replace(data, []byte(`"Project":"`+approval.Scope().Project+`"`), []byte(`"Project":"foreign-project"`), 1)
					case "failed":
						data = bytes.Replace(data, []byte(`"Succeeded":true`), []byte(`"Succeeded":false`), 1)
					case "after completion":
						s.completion.CompletedAt = fixedClock().Add(3 * time.Second)
					case "project":
						s.inputs.Project = "foreign-project"
					case "project number":
						s.number = "999999999"
					case "invalid completion":
						s.completion.CompletedAt = time.Time{}
					case "unsupported kind":
						selected = "backup"
					case "nil source":
						s = nil
					}
					if (fault == "scope" || fault == "failed") && bytes.Equal(data, raw) {
						t.Fatal("fault not applied")
					}
					if err := os.WriteFile(filepath.Join(path, name), data, 0600); err != nil {
						t.Fatal(err)
					}
					if fault == "missing" {
						if err := os.Remove(filepath.Join(path, name)); err != nil {
							t.Fatal(err)
						}
					}
					got, err := s.originalInitialBucket(selected)
					if fault != "none" {
						if err == nil {
							t.Fatal("invalid historical identity accepted")
						}
						return
					}
					if err != nil || got != want {
						t.Fatal("original identity", got, err)
					}
					if !bytes.Equal(s.files[name], raw) {
						t.Fatal("creation not included in source custody")
					}
					if err := os.WriteFile(filepath.Join(path, name), []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
					if s.unchanged() {
						t.Fatal("changed creation retained custody")
					}
					if _, err := s.originalInitialBucket(kind); err == nil {
						t.Fatal("changed creation reused")
					}
				})
			}
			// A valid outer envelope cannot hide contradictory nested provider evidence.
			var record map[string]json.RawMessage
			if json.Unmarshal(raw, &record) != nil {
				t.Fatal("record fixture")
			}
			record["Response"] = json.RawMessage(`{}`)
			growthSourceWrite(t, dir, name, record)
			if _, err := fresh().originalInitialBucket(kind); err == nil {
				t.Fatal("invalid nested response accepted")
			}
		})
	}
}
