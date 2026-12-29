// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestInitializationDiagnosticRejectsRawAndUnknownErrors(t *testing.T) {
	for _, err := range []error{nil, errors.New("mongodb://secret"), initializationFailureDiagnostic{"mongodb://secret"}, initializationFailureDiagnostic{""}} {
		if InitializationFailureStage(err) != "" {
			t.Fatal("unrecognized diagnostic escaped validation")
		}
	}
	for _, stage := range []string{"admission", "image-prepare", "replica-set-job", "root-user-job", "pbm-user-job", "pbm-heartbeat", "result-record"} {
		err := initializationFailureDiagnostic{stage}
		if err.Error() != errInitialization.Error() || !errors.Is(err, errInitialization) || InitializationFailureStage(fmt.Errorf("wrapped: %w", err)) != stage {
			t.Fatal("bounded diagnostic lost stage or error identity")
		}
	}
}

func TestInitializationFailureBeforeDisconnectIsPreserved(t *testing.T) {
	for i := 0; i < 20; i++ {
		c, base, _ := failedProtectionFixture(t)
		c.container = ""
		c.protectionReady = false
		c.protectionPending = ""
		server, client := net.Pipe()
		c.stream = client
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		a := &ownershipExchangeAuthority{key: base.key, cancel: cancel}
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = server.Close() }()
			if _, err := readControllerFrame(server); err != nil {
				return
			}
			_ = writeControllerFrame(server, "initialization-failed", InitializationFailureReport{"HostInitializationFailureV1", c.claim, "image-prepare"})
		}()
		err := (AdmissionExchangeOutcome{continuity: c}).MaintainOwnership(ctx, a)
		cancel()
		<-done
		if err == nil || a.observed != 1 || c.protectionReady || c.activated {
			t.Fatalf("failure lost or advanced session: %v, count %d", err, a.observed)
		}
	}
}

func TestInitializationFailureReportRejectsUnboundOrUnrecognizedData(t *testing.T) {
	claim := strings.Repeat("a", 64)
	for _, fault := range []string{"valid", "claim", "stage", "unknown", "duplicate", "signature", "kind"} {
		report := InitializationFailureReport{"HostInitializationFailureV1", claim, "image-prepare"}
		if fault == "claim" {
			report.ClaimSHA256 = strings.Repeat("b", 64)
		}
		if fault == "stage" {
			report.Stage = "mongodb://secret"
		}
		raw, _ := json.Marshal(report)
		frame := ControllerFrame{Kind: "initialization-failed", Document: raw}
		switch fault {
		case "unknown":
			frame.Document = append(raw[:len(raw)-1], []byte(`,"secret":"hidden"}`)...)
		case "duplicate":
			frame.Document = append(raw[:len(raw)-1], []byte(`,"stage":"image-prepare"}`)...)
		case "signature":
			frame.Signature = []byte("unexpected")
		case "kind":
			frame.Kind = "initialized"
		}
		_, err := ParseInitializationFailureReport(frame, claim)
		if (err == nil) != (fault == "valid") {
			t.Fatal("incorrect validation", fault)
		}
	}
}

func TestInitializationFailureSenderUsesOriginalClaimAndBoundedStage(t *testing.T) {
	claim, _ := controllerClaimFixture(t)
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	channel := &ControllerChannel{ctx: ctx, cancel: cancel, conn: server, claim: claim}
	received := make(chan ControllerFrame, 1)
	go func() { frame, _ := readControllerFrame(client); received <- frame }()
	if err := channel.ReportInitializationFailure(initializationFailureDiagnostic{"mongo-start"}); err != nil {
		t.Fatal(err)
	}
	frame := <-received
	report, err := ParseInitializationFailureReport(frame, claim.Digest())
	if err != nil || report.Stage != "mongo-start" {
		t.Fatal("sender lost bound stage", err)
	}
	cancel()
	if channel.ReportInitializationFailure(initializationFailureDiagnostic{"mongo-start"}) == nil {
		t.Fatal("canceled stream accepted report")
	}
	if channel.ReportInitializationFailure(errors.New("mongodb://secret")) == nil {
		t.Fatal("raw error accepted")
	}
}
