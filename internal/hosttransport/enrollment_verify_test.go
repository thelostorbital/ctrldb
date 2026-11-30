// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestEnrollmentReadbackRequiresExactIndependentEvidence(t *testing.T) {
	for _, fault := range []string{"valid", "bad-receipt", "bad-payload", "wrong-host", "canceled", "wrong-key", "wrong-input", "wrong-intent", "changed-result", "duplicate", "overflow", "failed-exit", "interrupted"} {
		t.Run(fault, func(t *testing.T) {
			var report EnrollmentVerification
			ready := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn, b, uploaded, commands := bootstrapSSH(t, strings.Repeat("a", 64), "readback", func(_ string) ([]byte, uint32) {
				<-ready
				raw, _ := json.Marshal(report)
				raw = append(raw, '\n')
				if fault == "duplicate" {
					raw = append([]byte(`{"Schema":"HostEnrollmentVerificationV1",`), raw[1:]...)
				}
				if fault == "overflow" {
					raw = bytes.Repeat([]byte("x"), 17000)
				}
				if fault == "failed-exit" {
					return raw, 1
				}
				if fault == "interrupted" {
					cancel()
				}
				return raw, 0
			})
			r := EnrollmentRequest{b.SSH, b.OperationID, b.Project, b.Zone, b.InstanceID}
			payload := enrollmentPayloadFixture(t, &r)
			var input hostoperation.SessionEnrollmentInput
			if json.Unmarshal(payload, &input) != nil {
				t.Fatal("fixture")
			}
			receipt := hostoperation.SessionEnrollmentReceipt{Schema: "HostSessionEnrollmentResultV1", OperationID: r.OperationID, SessionKeySHA256: r.SSH.SessionKeySHA256, InputSHA256: bootstrapDigest(input.RunnerInput), BundleSHA256: r.SSH.ReleaseSHA256, RecordedAt: time.Now().UTC(), ExpiresAt: r.SSH.ExpiresAt}
			result, _ := json.Marshal(receipt)
			intent := receipt
			intent.Schema = "HostSessionEnrollmentIntentV1"
			intentRaw, _ := json.Marshal(intent)
			report = EnrollmentVerification{Schema: "HostEnrollmentVerificationV1", SessionKeySHA256: r.SSH.SessionKeySHA256, InputSHA256: receipt.InputSHA256, Intent: intentRaw, Result: result}
			switch fault {
			case "bad-receipt":
				receipt.OperationID = "op-ffffffffffffffff"
			case "bad-payload":
				payload = append(payload, ' ')
			case "wrong-host":
				r.SSH.HostKey = signer(t).PublicKey()
			case "canceled":
				cancel()
			case "wrong-key":
				report.SessionKeySHA256 = strings.Repeat("f", 64)
			case "wrong-input":
				report.InputSHA256 = strings.Repeat("f", 64)
			case "wrong-intent":
				intent.OperationID = "op-ffffffffffffffff"
				report.Intent, _ = json.Marshal(intent)
			case "changed-result":
				receiptCopy := receipt
				receiptCopy.RecordedAt = receiptCopy.RecordedAt.Add(-time.Second)
				report.Result, _ = json.Marshal(receiptCopy)
			}
			close(ready)
			got, err := VerifyControllerEnrollment(ctx, conn, r, payload, receipt)
			if fault != "valid" {
				if err == nil || got.Schema != "" {
					t.Fatal("unverified enrollment accepted")
				}
				if fault == "bad-receipt" || fault == "bad-payload" || fault == "wrong-host" || fault == "canceled" {
					select {
					case <-commands:
						t.Fatal("invalid request dispatched")
					default:
					}
				}
				return
			}
			if err != nil || !bytes.Equal(got.Intent, intentRaw) || !bytes.Equal(got.Result, result) {
				t.Fatal("readback failed", err)
			}
			if len(<-uploaded) != 0 {
				t.Fatal("readback uploaded input")
			}
			command := <-commands
			want := "/usr/bin/sudo -n -- " + r.SSH.Stack + "/.release-" + r.SSH.ReleaseSHA256 + "/ctrldb-agent verify-enrollment --stack " + r.SSH.Stack + " --session-key-sha256 " + r.SSH.SessionKeySHA256 + " --input-sha256 " + receipt.InputSHA256 + " --result-sha256 " + bootstrapDigest(result)
			if command != want {
				t.Fatal("unscoped command")
			}
		})
	}
}
