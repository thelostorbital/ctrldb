// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func marshalResumeCommandValue(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signMaintenanceResumeCommand(t *testing.T, key ed25519.PrivateKey, command MaintenanceCommand) []byte {
	t.Helper()
	raw := marshalResumeCommandValue(t, command)
	return marshalResumeCommandValue(t, MaintenanceCommandEnvelope{
		"HostMaintenanceResumeCommandEnvelopeV1", raw, ed25519.Sign(key, MaintenanceResumeCommandSigningBytes(raw)),
	})
}

func TestMaintenanceResumeCommandAuthentication(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	now := time.Now().UTC()
	base := maintenanceProtocolCommand(p, "resume-begin")
	base.Schema = "HostMaintenanceResumeCommandV1"
	base.IssuedAt, base.ValidUntil = now.Add(-time.Second), now.Add(time.Minute)
	valid := signMaintenanceResumeCommand(t, key, base)
	got, digest, err := VerifyMaintenanceResumeCommand(valid, p.key, now)
	if err != nil || got.Kind != base.Kind || digest != maintenanceDigest(marshalResumeCommandValue(t, base)) {
		t.Fatal("valid resume command rejected", err)
	}
	if _, _, err := VerifyMaintenanceCommand(valid, p.key, now); err == nil {
		t.Fatal("preparation accepted recovery command")
	}
	old := maintenanceProtocolCommand(p, "finish")
	if _, _, err := VerifyMaintenanceResumeCommand(signMaintenanceCommand(t, key, old), p.key, now); err == nil {
		t.Fatal("recovery accepted preparation command")
	}
	tests := map[string]func(*MaintenanceCommand){
		"schema":             func(c *MaintenanceCommand) { c.Schema = "HostMaintenanceCommandV1" },
		"operation":          func(c *MaintenanceCommand) { c.OperationID = "" },
		"request":            func(c *MaintenanceCommand) { c.RequestSHA256 = "" },
		"nonce":              func(c *MaintenanceCommand) { c.ChallengeNonce = "" },
		"previous":           func(c *MaintenanceCommand) { c.PreviousSHA256 = "" },
		"zero-sequence":      func(c *MaintenanceCommand) { c.Sequence = 0 },
		"large-sequence":     func(c *MaintenanceCommand) { c.Sequence = 257 },
		"future":             func(c *MaintenanceCommand) { c.IssuedAt = now.Add(time.Second) },
		"expired":            func(c *MaintenanceCommand) { c.ValidUntil = now },
		"long-lived":         func(c *MaintenanceCommand) { c.ValidUntil = c.IssuedAt.Add(MaintenanceRequestLifetime + time.Second) },
		"old-kind":           func(c *MaintenanceCommand) { c.Kind = "begin" },
		"unknown-kind":       func(c *MaintenanceCommand) { c.Kind = "unknown" },
		"empty-payload":      func(c *MaintenanceCommand) { c.Payload = []byte{} },
		"unexpected-payload": func(c *MaintenanceCommand) { c.Payload = []byte("x") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			command := base
			mutate(&command)
			if _, _, err := VerifyMaintenanceResumeCommand(signMaintenanceResumeCommand(t, key, command), p.key, now); err == nil {
				t.Fatal("accepted invalid command")
			}
		})
	}
	var envelope MaintenanceCommandEnvelope
	if json.Unmarshal(valid, &envelope) != nil {
		t.Fatal("decode fixture")
	}
	envelope.Signature = ed25519.Sign(key, MaintenanceCommandSigningBytes(envelope.Command))
	if _, _, err := VerifyMaintenanceResumeCommand(marshalResumeCommandValue(t, envelope), p.key, now); err == nil {
		t.Fatal("accepted wrong signing domain with recovery schemas")
	}
	envelope.Signature = ed25519.Sign(key, MaintenanceResumeCommandSigningBytes(envelope.Command))
	for _, mutation := range []func(*MaintenanceCommandEnvelope){
		func(e *MaintenanceCommandEnvelope) { e.Signature = nil },
		func(e *MaintenanceCommandEnvelope) { e.Signature = make([]byte, ed25519.SignatureSize) },
		func(e *MaintenanceCommandEnvelope) { e.Command = append(append([]byte(nil), e.Command...), ' ') },
		func(e *MaintenanceCommandEnvelope) {
			e.Command = []byte(strings.Replace(string(e.Command), `"schema":`, `"extra":true,"schema":`, 1))
			e.Signature = ed25519.Sign(key, MaintenanceResumeCommandSigningBytes(e.Command))
		},
	} {
		bad := envelope
		mutation(&bad)
		if _, _, err := VerifyMaintenanceResumeCommand(marshalResumeCommandValue(t, bad), p.key, now); err == nil {
			t.Fatal("accepted malformed or unauthenticated command")
		}
	}
	for _, raw := range [][]byte{
		append(append([]byte(nil), valid...), '\n'),
		[]byte(strings.Replace(string(valid), `"schema":`, `"extra":true,"schema":`, 1)),
		[]byte(strings.Replace(string(valid), `"schema":`, `"schema":"HostMaintenanceResumeCommandEnvelopeV1","schema":`, 1)),
	} {
		if _, _, err := VerifyMaintenanceResumeCommand(raw, p.key, now); err == nil {
			t.Fatal("accepted noncanonical envelope")
		}
	}
	for _, sequence := range []uint64{128, 129, 137, 256} {
		command := base
		command.Sequence = sequence
		if _, _, err := VerifyMaintenanceResumeCommand(signMaintenanceResumeCommand(t, key, command), p.key, now); err != nil {
			t.Fatalf("valid sequence %d rejected", sequence)
		}
	}
}

func TestMaintenanceResumeCommandPayloadAndOrdering(t *testing.T) {
	p, key := maintenanceProtocolFixture(t)
	now := time.Now().UTC()
	kinds := []string{"resume-begin", "resume-engine", "resume-services", "resume-health",
		"resume-pitr", "resume-recovered-health", "resume-completion-health",
		"resume-complete-boot", "resume-complete", "finish", "refresh"}
	for index, kind := range kinds {
		command := maintenanceProtocolCommand(p, kind)
		command.Schema = "HostMaintenanceResumeCommandV1"
		command.IssuedAt, command.ValidUntil = now.Add(-time.Second), now.Add(time.Minute)
		maximum := 0
		switch kind {
		case "refresh":
			maximum = MaxMaintenanceEnvelopeBytes
		case "resume-pitr", "resume-completion-health":
			maximum = 16384
		}
		for _, size := range []int{-1, 0, 1, maximum, maximum + 1} {
			command.Payload = nil
			if size >= 0 {
				command.Payload = make([]byte, size)
			}
			_, _, err := VerifyMaintenanceResumeCommand(signMaintenanceResumeCommand(t, key, command), p.key, now)
			want := (maximum == 0 && size == -1) || (maximum > 0 && size > 0 && size <= maximum)
			if (err == nil) != want {
				t.Fatalf("%s payload %d accepted=%v", kind, size, err == nil)
			}
		}
		for stage := -1; stage <= 11; stage++ {
			want := stage == index
			if kind == "refresh" {
				want = stage > 0 && stage <= 6
			}
			if MaintenanceResumeCommandAllowed(stage, kind) != want {
				t.Fatalf("wrong stage %d acceptance for %s", stage, kind)
			}
		}
	}
	if !noMaintenanceFence(p.root) || p.session != nil {
		t.Fatal("wire verification created host authority")
	}
}
