// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

type diagnosticProtectionStream struct{ writes int }

func (*diagnosticProtectionStream) Read([]byte) (int, error) { return 0, io.EOF }
func (s *diagnosticProtectionStream) Write([]byte) (int, error) {
	s.writes++
	return 0, errors.New("sensitive-stream-payload")
}
func (*diagnosticProtectionStream) Close() error { return nil }

type diagnosticProtectionAuthority struct {
	*protectionExchangeAuthority
	issueFault string
}

func (a *diagnosticProtectionAuthority) IssueProtection(ctx context.Context, kind string) ([]byte, []byte, error) {
	switch a.issueFault {
	case "error":
		return nil, nil, errors.New("sensitive-provider-payload")
	case "pending":
		return nil, nil, ErrProtectionPending
	case "deadline":
		<-ctx.Done()
		return nil, nil, errors.New("sensitive-deadline-payload")
	}
	return a.protectionExchangeAuthority.IssueProtection(ctx, kind)
}

func TestProtectionDispatchDiagnosticsPreserveRejection(t *testing.T) {
	input, runner, public, key := protectionInputFixture(t)
	for _, tc := range []struct {
		name, issue, fault, stage string
		writes, intents           int
	}{
		{name: "issuer-error", issue: "error", stage: "protection-issue"},
		{name: "pending", issue: "pending"},
		{name: "deadline", issue: "deadline", stage: "protection-issue-deadline"},
		{name: "signature", fault: "signature", stage: "protection-command"},
		{name: "legacy-storage", fault: "storage-legacy", stage: "protection-command"},
		{name: "out-of-order", fault: "storage-out-of-order", stage: "protection-command"},
		{name: "intent-denied", fault: "intent-denied", stage: "protection-intent", intents: 1},
		{name: "uncertain-write", stage: "protection-write", writes: 1, intents: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := &diagnosticProtectionStream{}
			c := &controllerContinuity{stream: stream, key: public, input: input,
				claim: strings.Repeat("d", 64), container: strings.Repeat("a", 64),
				admission:       InitializationAdmission{Request: runner.Request},
				protectionReady: true, protectionCompleted: 1}
			a := &diagnosticProtectionAuthority{protectionExchangeAuthority: &protectionExchangeAuthority{
				ownershipExchangeAuthority: &ownershipExchangeAuthority{key: key}, continuity: c, fault: tc.fault}, issueFault: tc.issue}
			until := time.Now().Add(5 * time.Second)
			if tc.issue == "deadline" {
				until = time.Now().Add(10 * time.Millisecond)
			}
			err := c.dispatchNextProtection(context.Background(), a, until)
			if OwnershipFailureStage(err) != tc.stage || (err == nil) != (tc.stage == "") {
				t.Fatalf("diagnostic mismatch: %q, %v", OwnershipFailureStage(err), err)
			}
			if err != nil && (!errors.Is(err, errControllerChannel) || err.Error() != errControllerChannel.Error()) {
				t.Fatal("channel contract changed or private error exposed", err)
			}
			if stream.writes != tc.writes || len(a.beforeKinds) != tc.intents || c.protectionCompleted != 1 {
				t.Fatal("rejection dispatched or advanced protection", stream.writes, a.beforeKinds, c.protectionCompleted)
			}
			if tc.writes == 1 {
				if c.protectionPending != "storage" {
					t.Fatal("uncertain write lost pending state")
				}
				if c.dispatchNextProtection(context.Background(), a, until) != nil || stream.writes != 1 {
					t.Fatal("uncertain write was retried")
				}
			} else if c.protectionPending != "" {
				t.Fatal("rejected command became pending")
			}
		})
	}
}
