// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBootstrapVerificationUsesPinnedReadOnlyCommand(t *testing.T) {
	for _, mode := range []string{"ok", "wrong-hash", "wrong-count", "duplicate", "overflow", "failed-exit", "wrong-host", "bad-receipt", "bad-key", "bad-stack", "canceled", "stall"} {
		t.Run(mode, func(t *testing.T) {
			digest := strings.Repeat("a", 64)
			conn, r, payload, commands := bootstrapSSH(t, digest, "verify-"+mode)
			receipt := BootstrapReceipt{"BootstrapResultV1", "installed", r.OperationID, "ctrldb-test", digest, true, true, true, time.Now().UTC(), r.SSH.ExpiresAt}
			key := strings.Repeat("b", 64)
			sig := strings.Repeat("c", 64)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "wrong-host":
				r.SSH.HostKey = signer(t).PublicKey()
			case "bad-receipt":
				receipt.Operation = "op-ffffffffffffffff"
			case "bad-key":
				key = "invalid"
			case "bad-stack":
				r.SSH.Stack = "/opt/ctrldb-test;touch /tmp/unsafe"
			case "canceled":
				cancel()
			case "stall":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			got, err := VerifyBootstrapInstallation(ctx, conn, r, receipt, key, sig, 3)
			if mode != "ok" {
				if err == nil || got != (BootstrapVerification{}) {
					t.Fatal("uncertain verification returned evidence", err)
				}
				failure := SessionFailure(err)
				want := map[string]string{
					"wrong-hash": "verification-evidence", "wrong-count": "verification-evidence", "duplicate": "verification-evidence",
					"overflow": "verification-output-limit", "failed-exit": "verification-exit", "wrong-host": "ssh-handshake",
					"bad-receipt": "verification-request", "bad-key": "verification-request", "bad-stack": "verification-access", "canceled": "verification-request",
				}[mode]
				if !errors.Is(err, errBootstrap) || failure == nil || (want != "" && failure.Stage != want) {
					t.Fatal("missing safe verification diagnostic", failure, err)
				}
				if mode == "stall" && !failure.TimedOut || mode == "canceled" && !failure.Canceled {
					t.Fatal("lost cancellation classification", failure)
				}
				if mode == "bad-receipt" || mode == "bad-key" || mode == "bad-stack" || mode == "canceled" || mode == "wrong-host" {
					select {
					case <-commands:
						t.Fatal("invalid verification dispatched")
					default:
					}
				}
				return
			}
			if err != nil || got.ManifestSHA256 != digest || got.PublicKeySHA256 != key || got.SignatureSHA256 != sig || got.Files != 3 {
				t.Fatal(got, err)
			}
			if sent := <-payload; len(sent) != 0 {
				t.Fatal("read-only verification uploaded payload")
			}
			command := <-commands
			saved, _ := json.Marshal(receipt)
			want := "/usr/bin/sudo -n -- /opt/ctrldb-test/.release-" + digest + "/ctrldb-agent verify-installation --stack /opt/ctrldb-test --bundle-sha256 " + digest + " --key-sha256 " + key + " --signature-sha256 " + sig + " --result-sha256 " + bootstrapDigest(saved) + " --operation-id " + r.OperationID
			if command != want {
				t.Fatal("verification command scope")
			}
		})
	}
}

func TestBootstrapVerificationFailureDoesNotRetainRemoteOutput(t *testing.T) {
	for _, exitCode := range []uint32{0, 1} {
		digest := strings.Repeat("a", 64)
		conn, r, _, _ := bootstrapSSH(t, digest, "verify-secret", func(string) ([]byte, uint32) {
			return []byte("SYNTHETIC_REMOTE_SECRET"), exitCode
		})
		receipt := BootstrapReceipt{"BootstrapResultV1", "installed", r.OperationID, "ctrldb-test", digest, true, true, true, time.Now().UTC(), r.SSH.ExpiresAt}
		got, err := VerifyBootstrapInstallation(context.Background(), conn, r, receipt, strings.Repeat("b", 64), strings.Repeat("c", 64), 3)
		failure := SessionFailure(err)
		want := "verification-json"
		if exitCode != 0 {
			want = "verification-exit"
		}
		if err == nil || got != (BootstrapVerification{}) || failure == nil || failure.Stage != want {
			t.Fatal("invalid remote response accepted or misclassified", got, failure, err)
		}
		raw, marshalErr := json.Marshal(failure)
		if marshalErr != nil || strings.Contains(string(raw)+err.Error(), "SYNTHETIC_REMOTE_SECRET") {
			t.Fatal("remote output retained in failure")
		}
	}
}

func TestBootstrapVerificationFreshAccessPreservesExpiredInstallation(t *testing.T) {
	for _, mode := range []string{"ok", "expired-access", "wrong-host", "wrong-user", "wrong-stack", "wrong-release", "wrong-control", "changed-receipt", "late-receipt", "old-api"} {
		t.Run(mode, func(t *testing.T) {
			digest := strings.Repeat("a", 64)
			conn, original, payload, commands := bootstrapSSH(t, digest, "verify-ok")
			access := original.SSH
			original.SSH.ExpiresAt = time.Now().UTC().Add(-time.Minute)
			receipt := BootstrapReceipt{"BootstrapResultV1", "installed", original.OperationID, "ctrldb-test", digest, true, true, true, original.SSH.ExpiresAt.Add(-time.Minute), original.SSH.ExpiresAt}
			switch mode {
			case "expired-access":
				access.ExpiresAt = original.SSH.ExpiresAt
			case "wrong-host":
				access.HostKey = signer(t).PublicKey()
			case "wrong-user":
				access.User = "another_user"
			case "wrong-stack":
				access.Stack = "/opt/another-stack"
			case "wrong-release":
				access.ReleaseSHA256 = strings.Repeat("f", 64)
			case "wrong-control":
				access.ControlRead = &ControlReadTarget{}
			case "changed-receipt":
				receipt.ExpiresAt = access.ExpiresAt
			case "late-receipt":
				receipt.RecordedAt = original.SSH.ExpiresAt.Add(time.Second)
			}
			key, sig := strings.Repeat("b", 64), strings.Repeat("c", 64)
			var got BootstrapVerification
			var err error
			if mode == "old-api" {
				got, err = VerifyBootstrapInstallation(context.Background(), conn, original, receipt, key, sig, 3)
			} else {
				got, err = VerifyBootstrapInstallationWithAccess(context.Background(), conn, original, access, receipt, key, sig, 3)
			}
			if mode != "ok" {
				if err == nil || got != (BootstrapVerification{}) {
					t.Fatal("invalid renewed access accepted", err)
				}
				select {
				case <-commands:
					t.Fatal("invalid renewed access dispatched")
				default:
				}
				return
			}
			if err != nil || got.ManifestSHA256 != digest {
				t.Fatal("fresh read-only verification failed", got, err)
			}
			if len(<-payload) != 0 {
				t.Fatal("verification uploaded installation payload")
			}
		})
	}
}
