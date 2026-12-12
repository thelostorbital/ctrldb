// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/gcp"
)

func TestOperationCLIInspectsIncompleteRecordsWithoutCloudOrSecrets(t *testing.T) {
	a := statusCLIArgs(t)
	dir := a[2]
	args := []string{"operation", "inspect", "--state-dir", dir, "--operation", "op-1111111111111111"}
	file := filepath.Join(dir, "deployment-network-op-1111111111111111.intent.json")
	raw := []byte(`{"originalResponse":"SYNTHETIC_SECRET"}`)
	if os.WriteFile(file, raw, 0600) != nil {
		t.Fatal("write")
	}
	r := runCLI(t, Providers{}, fixedNow, append(args, "--json")...)
	var report gcp.OperationInspection
	if r.code != ExitPartial || json.Unmarshal([]byte(r.stdout), &report) != nil || report.State != "incomplete" || report.ProviderObserved || report.ResumeAuthorized || strings.Contains(r.stdout+r.stderr, "SYNTHETIC_SECRET") {
		t.Fatal(r)
	}
	r = runCLI(t, Providers{}, fixedNow, args...)
	if r.code != ExitPartial || !strings.Contains(r.stdout, "current lock, provider outcomes and quiescence were not observed") {
		t.Fatal(r)
	}
	if os.WriteFile(file, []byte(`{"x":1,"x":2}`), 0600) != nil {
		t.Fatal("write")
	}
	r = runCLI(t, Providers{}, fixedNow, append(args, "--json")...)
	if r.code != ExitPreconditionFailed || !strings.Contains(r.stdout, "invalid-evidence") {
		t.Fatal(r)
	}
}

func TestOperationCLIRejectsInvalidArgumentsAndUnsafeDirectory(t *testing.T) {
	for _, args := range [][]string{{"operation"}, {"operation", "resume"}, {"operation", "inspect"}, {"operation", "inspect", "--state-dir", "relative", "--operation", "op-1111111111111111"}} {
		r := runCLI(t, Providers{}, fixedNow, args...)
		if (r.code != ExitUsage && r.code != ExitPreconditionFailed) || r.stdout != "" {
			t.Fatal(r)
		}
	}
}
