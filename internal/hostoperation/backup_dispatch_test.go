// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestBackupPermitPurposeFreshnessAndOriginalStorage(t *testing.T) {
	pub, key, storage, now := storagePermitFixture(t)
	base := PBMBackupPermit{Schema: "HostPBMBackupProtectionV1", Request: storage.Request, StorageConfigID: strings.Repeat("1", 24), StorageDocumentSHA256: strings.Repeat("b", 64), StorageEpoch: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, ProtectionSHA256: storage.ProtectionSHA256, BudgetSHA256: strings.Repeat("c", 64), ObservedAt: now, ValidUntil: now.Add(PBMBackupPermitLifetime)}
	for _, fault := range []string{"none", "purpose", "budget", "storage ID", "storage hash", "epoch", "future", "expired", "long window", "wrong key", "signature", "unknown", "duplicate", "whitespace"} {
		t.Run(fault, func(t *testing.T) {
			permit, at := base, now
			switch fault {
			case "purpose":
				permit.Schema = "HostPBMStorageProtectionV1"
			case "budget":
				permit.BudgetSHA256 = ""
			case "storage ID":
				permit.StorageConfigID = strings.Repeat("0", 24)
			case "storage hash":
				permit.StorageDocumentSHA256 = "bad"
			case "epoch":
				permit.StorageEpoch = hostmongo.Timestamp{}
			case "future":
				at = now.Add(-time.Second)
			case "expired":
				at = permit.ValidUntil
			case "long window":
				permit.ValidUntil = now.Add(PBMBackupPermitLifetime + time.Second)
			}
			raw, err := json.Marshal(permit)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "unknown":
				raw = append([]byte(`{"untrusted":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"schema":"HostPBMBackupProtectionV1",`), raw[1:]...)
			case "whitespace":
				raw = append(raw, '\n')
			}
			sig := ed25519.Sign(key, raw)
			trust := append([]byte(nil), pub...)
			if fault == "signature" {
				sig[0] ^= 1
			}
			if fault == "wrong key" {
				trust[0] ^= 1
			}
			proof, err := VerifyPBMBackupPermit(trust, raw, sig, at)
			if fault == "none" {
				if err != nil || proof == nil {
					t.Fatal("valid permit rejected", err)
				}
				clear(raw)
				clear(sig)
				clear(trust)
				if !validBackupPermit(proof.permit, now) || len(proof.evidence) == 0 {
					t.Fatal("caller changed sealed permit")
				}
			} else if err != errInitialization || proof != nil {
				t.Fatal("invalid backup permit accepted", fault)
			}
		})
	}
}
func TestBackupAttemptSharedAcrossConcurrentHostHandles(t *testing.T) {
	authority := &pbmServiceAuthority{job: &engineJob{}}
	aliases := []*pbmServiceAuthority{authority, authority}
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for _, a := range aliases {
		wg.Go(func() { results <- a.consumeBackupAttempt() })
	}
	wg.Wait()
	close(results)
	wins := 0
	for success := range results {
		if success {
			wins++
		}
	}
	if wins != 1 || authority.consumeBackupAttempt() {
		t.Fatal("backup replay admitted")
	}
}
func TestBackupHostRefusesMissingStateAndImpossibleReceipt(t *testing.T) {
	for _, s := range []*InitializedHost{nil, {}, {closed: true}} {
		r, err := s.DispatchBackup(context.Background(), host.PBMStorageConfiguration{}, &SignedPBMBackupProtection{})
		if !errors.Is(err, errInitialization) || BackupFailedStage(err) != "state" || r != (hostmongo.BackupDispatchReceipt{}) {
			t.Fatal("missing state dispatched", BackupFailedStage(err))
		}
	}
	a := &hostBackupAuthority{intent: &hostmongo.BackupCommandIntent{}, records: map[string]jobEvidence{}}
	if a.RecordBackupCommand(context.Background(), hostmongo.BackupDispatchReceipt{Dispatched: true, ReadbackVerified: true}) != errInitialization {
		t.Fatal("impossible acknowledgement recorded")
	}
}

func TestBackupPartialResultPreservedUnderOriginalClaim(t *testing.T) {
	for _, fault := range []string{"lost reply", "acknowledged", "verified", "replaced claim"} {
		t.Run(fault, func(t *testing.T) {
			root, request, key, now := fixture(t)
			claim := acquire(t, root, request, key, now)
			a := &hostBackupAuthority{host: &InitializedHost{claim: claim, pbm: &StartedPBM{authority: &pbmServiceAuthority{job: &engineJob{}}}}, records: map[string]jobEvidence{}}
			intent := hostmongo.BackupCommandIntent{Backup: hostmongo.BackupIdentity{Name: "ctrldb-" + strings.Repeat("1", 24), OperationID: strings.Repeat("1", 24)}, DocumentSHA256: strings.Repeat("a", 64), ConfigurationSHA256: strings.Repeat("b", 64), Timestamp: now.Unix()}
			a.intent = &intent
			if err := a.write(context.Background(), "pbm.backup.intent.json", intent); err != nil {
				t.Fatal(err)
			}
			receipt := hostmongo.BackupDispatchReceipt{Intent: intent, Dispatched: true, Acknowledged: fault != "lost reply", ReadbackVerified: fault == "verified"}
			if fault == "replaced claim" {
				raw, err := root.ReadFile(claimName)
				if err != nil {
					t.Fatal(err)
				}
				if err := root.Rename(claimName, "original-claim"); err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile(claimName, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			canceled, cancel := context.WithCancel(context.Background())
			cancel()
			err := a.RecordBackupCommand(context.WithoutCancel(canceled), receipt)
			if fault == "replaced claim" {
				if err != errInitialization || a.result != nil {
					t.Fatal("replaced claim retained custody")
				}
				if _, err := root.Lstat("pbm.backup.result.json"); !os.IsNotExist(err) {
					t.Fatal("replacement claim wrote result")
				}
				return
			}
			if err != nil || a.result == nil || *a.result != receipt {
				t.Fatal("partial result lost", err)
			}
			raw, err := root.ReadFile("pbm.backup.result.json")
			if err != nil {
				t.Fatal(err)
			}
			var saved struct {
				Schema      string
				ClaimSHA256 string
				Receipt     hostmongo.BackupDispatchReceipt
			}
			if json.Unmarshal(raw, &saved) != nil || saved.ClaimSHA256 != claim.Digest() || saved.Receipt != receipt {
				t.Fatal("durable receipt differs")
			}
			if a.RecordBackupCommand(context.Background(), receipt) != errInitialization {
				t.Fatal("result replay accepted")
			}
		})
	}
}

// Live attempts 118 and 119 stopped the backup step before any record with no
// reason on the host. Each failed gate now has a fixed name for the host log.
func TestBackupDispatchNamesItsFailedCheck(t *testing.T) {
	root, request, key, now := fixture(t)
	claim := acquire(t, root, request, key, now)
	a := &hostBackupAuthority{host: &InitializedHost{claim: claim}, permit: &SignedPBMBackupProtection{}, records: map[string]jobEvidence{}}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := a.checkStage(canceled); got != "context-canceled" {
		t.Fatal("canceled check named", got)
	}
	if a.check(context.Background()) == nil || a.stage != "permit" {
		t.Fatal("invalid permit not named", a.stage)
	}
	for _, c := range []struct {
		err  error
		want string
	}{{errHostIdentity, "recovery-identity"}, {fmt.Errorf("wrapped: %w", errControllerOwnership), "recovery-ownership"}, {errMongoKernel, "recovery-kernel"}, {errors.New("host input contents changed"), "recovery-inputs"}} {
		if got := backupRecoveryStage(c.err); got != c.want {
			t.Fatal("recovery stage", got, c.want)
		}
	}
	for _, stage := range []string{"check-recovery-identity-deadline", "dispatch-storage-observe-canceled", "final-check-permit-after-observe", "permit-verify", "protection-write-deadline"} {
		if !accessFailedStage.MatchString(stage) {
			t.Fatal("stage not loggable", stage)
		}
	}
	staged := backupStageError{"ca", "check-observe=1x20012ms"}
	if BackupFailedStage(staged) != "ca" || BackupFailedStage(errInitialization) != "" || !errors.Is(staged, errInitialization) || staged.Error() != errInitialization.Error() {
		t.Fatal("stage error does not keep the initialization refusal")
	}
	if BackupFailedTiming(staged) != "check-observe=1x20012ms" || BackupFailedTiming(errInitialization) != "" || strings.Contains(staged.Error(), "ms") {
		t.Fatal("stage error timing", BackupFailedTiming(staged))
	}
}
