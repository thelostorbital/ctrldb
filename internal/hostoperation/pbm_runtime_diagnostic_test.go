// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestPBMRuntimeDiagnosticsRetainRefusalAndCustody(t *testing.T) {
	for _, fault := range []string{"missing-inspection", "input-tampering", "cancelled", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			a, _ := pbmReceiptFixture(t)
			c := a.inputs.inputs.claim
			s := &StartedPBM{inputs: a.inputs, authority: a}
			ctx := context.Background()
			want := "inspection"
			switch fault {
			case "input-tampering":
				if err := c.root.WriteFile("pbm.inputs.result.json", []byte("tampered"), 0600); err != nil {
					t.Fatal(err)
				}
				want = "inputs"
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = "inputs-cancelled"
			case "deadline":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
				want = "inputs-deadline"
			}
			stage, err := s.revalidateWithStage(ctx)
			if stage != want || err == nil || s.Revalidate(ctx) != err {
				t.Fatalf("refusal changed: stage=%q error=%v", stage, err)
			}
			j := &pbmStorageAuthority{service: s}
			if j.check(ctx) == nil || !validStorageFailureStage(j.failureStage) {
				t.Fatal("runtime diagnostic admitted storage or lost bounded stage")
			}
			if c.active != "mdb-pbm-init" {
				t.Fatal("runtime refusal released the claim")
			}
			for _, name := range []string{"pbm.storage.protection.json", "pbm.storage.admission.json", "pbm.storage.intent.json", "pbm.storage.result.json"} {
				if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("runtime refusal wrote storage evidence")
				}
			}
		})
	}
}

func TestRuntimeDiagnosticReceiptsCannotClaimSuccessOrForeignEvidence(t *testing.T) {
	input, runner, pub, key := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: PBMStorageProtectionRequest{ClaimSHA256: strings.Repeat("a", 64), ContainerID: strings.Repeat("b", 64), Project: runner.Request.Project, Zone: runner.Request.Zone, InstanceID: runner.Request.InstanceID, ManifestSHA256: desired.ManifestRevision(), ConfigurationSHA256: desired.SHA256(), ExpiresAt: runner.Request.ExpiresAt}, ProtectionSHA256: strings.Repeat("c", 64), ObservedAt: now, ValidUntil: now.Add(time.Minute)}
	raw, _ := json.Marshal(p)
	permit, err := VerifyPBMStoragePermit(pub, raw, ed25519.Sign(key, raw), now)
	if err != nil {
		t.Fatal(err)
	}
	stages := []string{"storage-runtime-deadline", "storage-runtime-cancelled"}
	for _, prefix := range []string{"storage-runtime-", "storage-runtime-after-permit-"} {
		for _, phase := range []string{"inputs", "inspection", "process", "records"} {
			for _, ending := range []string{"", "-deadline", "-cancelled"} {
				stages = append(stages, prefix+phase+ending)
			}
		}
	}
	for _, phase := range []string{"state", "engine", "script", "inputs", "evidence", "callback"} {
		for _, ending := range []string{"", "-deadline", "-cancelled"} {
			stages = append(stages, "storage-records-"+phase+ending)
		}
	}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			for _, partial := range []bool{false, true} {
				r := PBMStorageReceipt{FailureStage: stage}
				if partial {
					r = testStorageReceipt(p, now.Add(time.Second))
					r.FailureStage = stage
				}
				raw, _ := json.Marshal(r)
				if permit.ValidateStorageReceipt(raw, desired, false, now.Add(2*time.Second)) != nil || permit.ValidateStorageReceipt(raw, desired, true, now.Add(2*time.Second)) == nil {
					t.Fatal("diagnostic lost failure evidence or authorized success")
				}
				r.ClaimSHA256 = strings.Repeat("f", 64)
				raw, _ = json.Marshal(r)
				if permit.ValidateStorageReceipt(raw, desired, false, now.Add(2*time.Second)) == nil {
					t.Fatal("diagnostic accepted foreign evidence")
				}
			}
		})
	}
	for _, stage := range []string{"storage-runtime-inspection-password=secret", "storage-runtime-inputs-deadline-extra", "storage-runtime-unknown", "storage-runtime-after-permit-", "storage-records-engine-secret=value", "storage-records-unknown", "storage-records-engine-deadline-extra"} {
		raw, _ := json.Marshal(PBMStorageReceipt{FailureStage: stage})
		if permit.ValidateStorageReceipt(raw, desired, false, now) == nil {
			t.Fatal("arbitrary diagnostic accepted")
		}
	}
}
