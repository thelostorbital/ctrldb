// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

type failureReportAuthority struct {
	*protectionExchangeAuthority
}

func (a *failureReportAuthority) ObserveHostFrame(ctx context.Context, frame ControllerFrame) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errControllerOwnership
	}
	return a.protectionExchangeAuthority.ObserveHostFrame(ctx, frame)
}

func failedProtectionFixture(t *testing.T) (*controllerContinuity, *failureReportAuthority, ControllerFrame) {
	t.Helper()
	input, runner, public, key := protectionInputFixture(t)
	now := time.Now().UTC()
	c := &controllerContinuity{key: public, input: input, claim: strings.Repeat("d", 64), container: strings.Repeat("a", 64), protectionReady: true, protectionPending: "escrow", admission: InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: runner.Request, OwnershipSHA256: strings.Repeat("e", 64), ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute)}}
	desired, err := host.RenderProvisionedEscrow(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	p := EscrowProtectionPermit{Schema: "HostEscrowProtectionV1", ClaimSHA256: c.claim, ManifestSHA256: runner.Request.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: strings.Repeat("c", 64), ProjectNumber: "12345", ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute)}
	step := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: p, Step: "root", Parent: desired.Secrets()[0].Name}
	raw, _ := json.Marshal(step)
	c.protectionEscrow, err = VerifyEscrowStepPermit(public, raw, ed25519.Sign(key, raw), now)
	if err != nil {
		t.Fatal(err)
	}
	receipt := testEscrowStepReceipt(step, desired, raw, now)
	receipt.Complete = false
	receipt.CompletedAt = time.Time{}
	body, _ := json.Marshal(receipt)
	document, _ := json.Marshal(protectionResultEvent{"HostControllerProtectionResultV1", "escrow", body, false, false})
	a := &protectionExchangeAuthority{ownershipExchangeAuthority: &ownershipExchangeAuthority{key: key, cancel: func() {}}, continuity: c}
	return c, &failureReportAuthority{a}, ControllerFrame{Kind: "protection-result", Document: document}
}

func TestCanceledProtectionFailurePreservesOnlyValidatedEvidence(t *testing.T) {
	for _, fault := range []string{"valid", "signed", "foreign", "success", "unknown", "malformed"} {
		t.Run(fault, func(t *testing.T) {
			c, a, frame := failedProtectionFixture(t)
			server, client := net.Pipe()
			c.stream = client
			defer func() { _ = server.Close() }()
			defer func() { _ = client.Close() }()
			switch fault {
			case "signed":
				frame.Signature = []byte("unexpected")
			case "foreign":
				frame.Document = []byte(strings.ReplaceAll(string(frame.Document), c.claim, strings.Repeat("0", 64)))
			case "success":
				frame.Document = []byte(strings.ReplaceAll(string(frame.Document), `"succeeded":false`, `"succeeded":true`))
			case "unknown":
				frame.Kind = "unknown"
			case "malformed":
				frame.Document = []byte(`{"diagnostic":"must never be saved"}`)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := c.observe(ctx, a, frame, time.Now().Add(time.Minute)); err == nil {
				t.Fatal("failure advanced session")
			}
			want := 0
			if fault == "valid" {
				want = 1
			}
			if len(a.results) != want || c.protectionCompleted != 0 || c.protectionPending != "escrow" || len(a.issuedKinds) != 0 || c.activated {
				t.Fatal("invalid evidence or progress", a.results, c.protectionCompleted)
			}
		})
	}
}

func TestProtectionFailureImmediatelyBeforeDisconnectIsPreserved(t *testing.T) {
	for i := 0; i < 20; i++ {
		c, a, frame := failedProtectionFixture(t)
		server, client := net.Pipe()
		c.stream = client
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = server.Close() }()
			if _, err := readControllerFrame(server); err != nil {
				return
			}
			_ = writeSignedControllerFrame(server, frame.Kind, frame.Document, frame.Signature)
		}()
		err := (AdmissionExchangeOutcome{continuity: c}).MaintainOwnership(ctx, a)
		cancel()
		<-done
		if err == nil || len(a.results) != 1 || c.protectionCompleted != 0 || len(a.issuedKinds) != 0 || c.activated {
			t.Fatalf("attempt %d: report lost or session advanced: %v %v", i, err, a.results)
		}
	}
}
