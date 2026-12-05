// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestMaintenanceResumeAdmissionRefusesMissingOrUnauthenticatedInput(t *testing.T) {
	for _, fault := range []string{"nil context", "canceled", "nil root", "release key", "version", "pin", "unsigned", "malformed", "oversized"} {
		t.Run(fault, func(t *testing.T) {
			root, _ := bootFilesFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			key, version, pin := []byte("fixture-release-key"), "v0.0.0-test", strings.Repeat("a", 64)
			signed := []byte(`{"schema":"HostVMMaintenanceEnvelopeV1","request":{},"signature":null}`)
			target := root
			switch fault {
			case "nil context":
				ctx = nil
			case "canceled":
				cancel()
			case "nil root":
				target = nil
			case "release key":
				key = nil
			case "version":
				version = ""
			case "pin":
				pin = "unknown"
			case "malformed":
				signed = []byte("{")
			case "oversized":
				signed = bytes.Repeat([]byte("x"), MaxMaintenanceEnvelopeBytes+1)
			}
			before, err := os.ReadDir(root.Name())
			if err != nil {
				t.Fatal(err)
			}
			session, err := beginMaintenanceResume(ctx, target, key, version, pin, signed)
			if err == nil || session != nil {
				t.Fatal("invalid resume admission returned native custody", fault)
			}
			after, err := os.ReadDir(root.Name())
			if err != nil || len(before) != len(after) {
				t.Fatal("refused admission changed root entries", err)
			}
			for i := range before {
				if before[i].Name() != after[i].Name() || before[i].Type() != after[i].Type() {
					t.Fatal("refused admission changed root entries")
				}
			}
			if _, err := root.Lstat(maintenanceDirectory); !os.IsNotExist(err) {
				t.Fatal("refused admission created a maintenance journal")
			}
		})
	}
}

func TestMaintenanceResumeSessionCannotRecoverLostCustody(t *testing.T) {
	var missing *maintenanceResumeSession
	if missing.revalidate(context.Background()) == nil {
		t.Fatal("nil session accepted")
	}
	missing.close()
	for _, fault := range []string{"empty", "failed", "closed", "canceled", "nil context"} {
		t.Run(fault, func(t *testing.T) {
			s := &maintenanceResumeSession{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "failed":
				s.failed = true
			case "closed":
				s.closed = true
			case "canceled":
				cancel()
			case "nil context":
				ctx = nil
			}
			if s.revalidate(ctx) == nil || !s.failed {
				t.Fatal("missing or lost custody admitted")
			}
			if s.revalidate(context.Background()) == nil {
				t.Fatal("failed session revived")
			}
			s.close()
			s.close()
			if !s.closed || !s.failed {
				t.Fatal("close retained authority")
			}
		})
	}
}

func TestMaintenanceResumeSessionClosePreservesStopFence(t *testing.T) {
	stopped, root, _, seal := stoppedSealFixture(t)
	file, err := stopped.writeMaintenanceStageFile(maintenanceStopSealName, seal)
	if err != nil {
		t.Fatal(err)
	}
	stopped.stopSealFile = file
	s := &maintenanceResumeSession{root: root, history: &maintenanceResumeHistory{stopped: stopped, seal: seal, bootID: nextBootID}}
	s.close()
	s.close()
	if stopped.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("closing incomplete resume changed sealed stop or cleared fence")
	}
}
