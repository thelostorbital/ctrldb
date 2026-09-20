// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

func TestBootstrapDocumentsPinBothVerifiedBoundaries(t *testing.T) {
	coordinator, audit, state, _ := terminalCoordinatorFixture(t)
	result, err := coordinator.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, boundary := range []string{"held", "released"} {
		base := "bootstrap-" + coordinator.options.Envelope.OperationID + "-" + boundary
		path := filepath.Join(coordinator.options.Directory.Path(), base+"-inventory.json")
		encoded, err := readPrivateFile(path, maxBootstrapDocumentBytes)
		if err != nil {
			t.Fatal(err)
		}
		var inventory bootstrapInventory
		if err := json.Unmarshal(encoded, &inventory); err != nil {
			t.Fatal(err)
		}
		if inventory.CompletionProven || inventory.Boundary != boundary || inventory.Lock.Record.State != boundary ||
			inventory.EnvelopeSHA256 != coordinator.options.Envelope.EnvelopeSHA256 || len(inventory.Results) == 0 {
			t.Fatalf("incorrect boundary inventory: %s", boundary)
		}
		if boundary == "released" && (inventory.ReleaseResult != result.ReleaseResult || !equalCanonicalValue(inventory.Lock, result.FinalLock)) {
			t.Fatal("release identity not pinned")
		}
		runbook, err := readPrivateFile(filepath.Join(coordinator.options.Directory.Path(), base+"-runbook.md"), maxBootstrapDocumentBytes)
		if err != nil || !bytes.Contains(runbook, []byte("Do not delete the environment lock")) {
			t.Fatalf("runbook: %v", err)
		}
	}
	// Exact replay is local readback, not operation resume or a replacement.
	_, err = documentVerifiedBootstrap(context.Background(), coordinator.options.Directory, audit, state, coordinator.options.Envelope, true)
	if err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapDocumentConflictBlocksTerminal(t *testing.T) {
	for _, boundary := range []string{"held", "released"} {
		t.Run(boundary, func(t *testing.T) {
			coordinator, _, _, lifecycle := terminalCoordinatorFixture(t)
			name := "bootstrap-" + coordinator.options.Envelope.OperationID + "-" + boundary + "-inventory.json"
			path := filepath.Join(coordinator.options.Directory.Path(), name)
			original := []byte("preserve existing evidence")
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := coordinator.Run(context.Background())
			want := ErrBootstrapRecoveryRequired
			if boundary == "released" {
				want = ErrBootstrapReleasePending
			}
			if !errors.Is(err, want) || result.Status == string(domain.OperationComplete) || lifecycle.finalized {
				t.Fatalf("conflict accepted: status=%s err=%v", result.Status, err)
			}
			content, readErr := os.ReadFile(path)
			if readErr != nil || !bytes.Equal(content, original) {
				t.Fatal("existing evidence overwritten")
			}
			lock, readErr := coordinator.lock.ReadExact(context.Background())
			if readErr != nil || lock.Record.State != boundary {
				t.Fatalf("wrong lock boundary: %v", readErr)
			}
		})
	}
}

func TestBootstrapDocumentPublishRejectsUnsafeLocalState(t *testing.T) {
	for _, failure := range []string{"canceled", "directory permissions", "file permissions", "symlink", "traversal", "oversize", "zero directory"} {
		t.Run(failure, func(t *testing.T) {
			directory := fixtureStateDirectory(t)
			ctx := context.Background()
			name := "bootstrap-test-inventory.json"
			content := []byte("synthetic evidence")
			switch failure {
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			case "directory permissions":
				if err := os.Chmod(directory.Path(), 0o755); err != nil {
					t.Fatal(err)
				}
			case "file permissions":
				if err := os.WriteFile(filepath.Join(directory.Path(), name), content, 0o644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				target := filepath.Join(directory.Path(), "original.json")
				if err := os.WriteFile(target, content, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(directory.Path(), name)); err != nil {
					t.Fatal(err)
				}
			case "traversal":
				name = "../escape.json"
			case "oversize":
				content = []byte(strings.Repeat("x", maxBootstrapDocumentBytes+1))
			case "zero directory":
				directory = StateDirectory{}
			}
			if err := publishBootstrapDocument(ctx, directory, name, content); err == nil {
				t.Fatal("unsafe publication accepted")
			}
		})
	}
}
