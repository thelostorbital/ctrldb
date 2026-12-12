// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
)

type statusReaderFunc func(context.Context, gcp.VerifyOptions) (gcp.DeploymentStatus, error)

func (f statusReaderFunc) StatusDeployment(c context.Context, o gcp.VerifyOptions) (gcp.DeploymentStatus, error) {
	return f(c, o)
}

func cliStatusFixture() gcp.DeploymentStatus {
	at := fixedNow.Add(-time.Minute)
	s := gcp.DeploymentStatus{Schema: "DeploymentStatusV1", Environment: "staging", Project: "example-project", ProjectNumber: "123456789012", OperationID: "op-1111111111111111", Instance: "example-vm", InstanceID: "987654321", Zone: "us-central1-a", ObservedAt: at, ValidUntil: fixedNow.Add(time.Minute), ProtectionGaps: []string{}}
	s.Followup = gcp.DeploymentVerification{Schema: "DeploymentVerificationV1", Environment: s.Environment, OperationID: s.OperationID, CheckedAt: at, DRCopy: gcp.DRCopyCheck{State: "verified"}, Heartbeat: gcp.VerifyCheck{State: "verified"}, Alerts: gcp.VerifyCheck{State: "verified"}, Firewalls: gcp.VerifyCheck{State: "verified"}, BackupTags: gcp.VerifyCheck{State: "verified"}}
	for _, name := range []string{"vm", "mongodb-primary", "pbm-agent", "backup-storage", "pitr-running", "pitr-lag", "backup-age", "scheduled-backup-age", "root-disk-usage", "data-disk-usage", "memory-usage", "tls-expiry", "health-probe", "scheduled-backup-result", "cpu-usage"} {
		value := 1.0
		s.Checks = append(s.Checks, gcp.StatusCheck{Name: name, State: "healthy", ObservedAt: &at, Value: &value})
	}
	return s
}

func statusCLIArgs(t *testing.T) []string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return []string{"status", "--state-dir", dir, "--apply-operation", "op-1111111111111111", "--gcloud", "/example/gcloud"}
}

func TestStatusCLIReportsHealthAndExitCodes(t *testing.T) {
	for _, tc := range []struct {
		fault string
		code  int
	}{{"healthy", ExitOK}, {"warning", ExitPartial}, {"unknown", ExitPartial}, {"failed", ExitVerificationFailed}, {"pending", ExitPartial}, {"followup-failed", ExitVerificationFailed}, {"gap", ExitPartial}} {
		t.Run(tc.fault, func(t *testing.T) {
			reader := statusReaderFunc(func(_ context.Context, o gcp.VerifyOptions) (gcp.DeploymentStatus, error) {
				if o.ApplyOperationID != "op-1111111111111111" {
					t.Fatal("wrong operation")
				}
				s := cliStatusFixture()
				switch tc.fault {
				case "warning", "unknown", "failed":
					s.Checks[1].State = tc.fault
				case "pending":
					s.Followup.DRCopy.State = "pending"
				case "followup-failed":
					s.Followup.Heartbeat.State = "failed"
				case "gap":
					s.ProtectionGaps = []string{"delivery unverified"}
				}
				return s, nil
			})
			args := statusCLIArgs(t)
			result := runCLI(t, Providers{DeploymentStatus: reader}, fixedNow, append(args, "--json")...)
			var s gcp.DeploymentStatus
			if result.code != tc.code || json.Unmarshal([]byte(result.stdout), &s) != nil || s.Schema != "DeploymentStatusV1" {
				t.Fatal(result)
			}
			result = runCLI(t, Providers{DeploymentStatus: reader}, fixedNow, args...)
			if result.code != tc.code || result.stdout == "" {
				t.Fatal(result)
			}
		})
	}
}

func TestStatusCLIRejectsUnusableReportsWithoutOutput(t *testing.T) {
	for _, fault := range []string{"expired", "future", "operation", "duplicate", "unknown-check", "unknown-state", "missing-value", "future-point", "stale-healthy", "error"} {
		t.Run(fault, func(t *testing.T) {
			reader := statusReaderFunc(func(context.Context, gcp.VerifyOptions) (gcp.DeploymentStatus, error) {
				s := cliStatusFixture()
				switch fault {
				case "expired":
					s.ValidUntil = fixedNow
				case "future":
					s.ObservedAt = fixedNow.Add(time.Second)
				case "operation":
					s.OperationID = "op-2222222222222222"
				case "duplicate":
					s.Checks[1].Name = "vm"
				case "unknown-check":
					s.Checks[1].Name = "invented"
				case "unknown-state":
					s.Checks[1].State = "ok"
				case "missing-value":
					s.Checks[1].Value = nil
				case "future-point":
					at := fixedNow.Add(time.Hour)
					s.Checks[1].ObservedAt = &at
				case "stale-healthy":
					at := fixedNow.Add(-time.Hour)
					s.Checks[1].ObservedAt = &at
				case "error":
					return s, errors.New("unavailable")
				}
				return s, nil
			})
			r := runCLI(t, Providers{DeploymentStatus: reader}, fixedNow, append(statusCLIArgs(t), "--json")...)
			if r.code != ExitPreconditionFailed || r.stdout != "" {
				t.Fatal(r)
			}
		})
	}
}

func TestStatusCLIRejectsMissingArgumentsBeforeProvider(t *testing.T) {
	reader := statusReaderFunc(func(context.Context, gcp.VerifyOptions) (gcp.DeploymentStatus, error) {
		t.Fatal("invalid input reached provider")
		return gcp.DeploymentStatus{}, nil
	})
	r := runCLI(t, Providers{DeploymentStatus: reader}, fixedNow, "status")
	if r.code != ExitUsage || r.stdout != "" {
		t.Fatal(r)
	}
}
