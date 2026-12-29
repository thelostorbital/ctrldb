// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

var resumeTransportStages = []string{"resume-begin", "resume-engine", "resume-services", "resume-health",
	"resume-pitr", "resume-recovered-health", "resume-recovered-health", "resume-completion-health",
	"resume-complete-boot", "resume-complete", "finish"}

// These fixtures exercise transport, not independent database evidence.
func validateResumeTransportFixture(ctx context.Context, r hostoperation.MaintenanceCommandResult) error {
	if r.Kind == "resume-recovered-health" {
		if string(r.Receipt) != `{"pending":true,"health":null}` && string(r.Receipt) != `{"pending":false,"health":{}}` {
			return errMaintenanceAdmission
		}
		return nil
	}
	return validateMaintenanceFixture(ctx, r)
}

func TestMaintenanceResumeSSHCompletesPendingSequence(t *testing.T) {
	for _, fault := range []string{"", "finish exit", "finish bytes"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, fault, true)
			session, err := OpenMaintenanceResume(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey),
				signedMaintenanceTransportFixture(t, grant, key, "restart"), access.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, err := session.Challenge()
			if err != nil || challenge.Schema != "HostMaintenanceResumeChallengeV1" {
				t.Fatal("wrong challenge", err)
			}
			if command := <-peer.command; !strings.Contains(command, "/ctrldb-agent control-read --target ") ||
				!strings.HasSuffix(command, "/ctrldb-agent run-maintenance-resume-session --stack "+access.Stack+" --session-key-sha256 "+access.SessionKeySHA256) {
				t.Fatal("wrong recovery SSH command")
			}
			for _, kind := range resumeTransportStages {
				var payload []byte
				if kind == "resume-pitr" || kind == "resume-completion-health" {
					payload = []byte("{}")
				}
				command, err := session.DraftCommand(kind, payload, challenge.ValidUntil)
				if err != nil || command.Schema != "HostMaintenanceResumeCommandV1" {
					t.Fatal("draft", kind, err)
				}
				signed := signMaintenanceTransportCommand(t, key, command)
				if kind == "finish" {
					if err := session.Finish(context.Background(), signed); (err == nil) != (fault == "") {
						t.Fatal("finish", err)
					}
				} else if _, err := session.Exchange(context.Background(), signed, validateResumeTransportFixture); err != nil {
					t.Fatal(kind, err)
				}
			}
			if peer.calls.Load() != 11 {
				t.Fatal("unexpected command count")
			}
			if _, err := session.DraftCommand("finish", nil, challenge.ValidUntil); err == nil {
				t.Fatal("finished session revived")
			}
		})
	}
}

func TestMaintenanceResumeSSHRejectsForeignMessages(t *testing.T) {
	for _, fault := range []string{"challenge mode", "challenge request", "challenge unknown", "result mode", "result request", "result command", "result sequence", "result nonce", "result kind", "result future", "result unknown", "result receipt", "lost reply", "old command", "reject receipt"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, fault, true)
			session, err := OpenMaintenanceResume(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signedMaintenanceTransportFixture(t, grant, key, "restart"), access.ExpiresAt)
			if strings.HasPrefix(fault, "challenge") {
				if err == nil || session != nil || peer.calls.Load() != 0 {
					t.Fatal("foreign challenge admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, _ := session.Challenge()
			command, err := session.DraftCommand("resume-begin", nil, challenge.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "old command" {
				command.Schema = "HostMaintenanceCommandV1"
				command.Kind = "begin"
			}
			validate := validateResumeTransportFixture
			if fault == "reject receipt" {
				validate = func(context.Context, hostoperation.MaintenanceCommandResult) error { return errMaintenanceAdmission }
			}
			if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validate); err == nil {
				t.Fatal("foreign message admitted")
			}
			if _, err := session.DraftCommand("resume-begin", nil, challenge.ValidUntil); err == nil {
				t.Fatal("failed session revived")
			}
			want := int32(1)
			if fault == "old command" {
				want = 0
			}
			if peer.calls.Load() != want {
				t.Fatal("unexpected retry/effect")
			}
		})
	}
}

func TestMaintenanceResumeSSHRejectsStopBeforeDispatch(t *testing.T) {
	grant, _, key := quiescenceGrantFixture(t)
	conn, access, peer := maintenanceSSHFixture(t, grant, key, "", true)
	session, err := OpenMaintenanceResume(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signedMaintenanceTransportFixture(t, grant, key), access.ExpiresAt)
	if err == nil || session != nil || peer.requests.Load() != 0 || peer.calls.Load() != 0 {
		t.Fatal("stop admission reached SSH execution")
	}
}

func TestMaintenanceResumeSSHPendingReceiptsAndLimit(t *testing.T) {
	for _, fault := range []string{"pending with health", "ready without health", "always pending"} {
		t.Run(fault, func(t *testing.T) {
			grant, _, key := quiescenceGrantFixture(t)
			conn, access, peer := maintenanceSSHFixture(t, grant, key, fault, true)
			session, err := OpenMaintenanceResume(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signedMaintenanceTransportFixture(t, grant, key, "restart"), access.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			challenge, _ := session.Challenge()
			for _, kind := range resumeTransportStages[:5] {
				var payload []byte
				if kind == "resume-pitr" {
					payload = []byte("{}")
				}
				c, err := session.DraftCommand(kind, payload, challenge.ValidUntil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, c), validateResumeTransportFixture); err != nil {
					t.Fatal(err)
				}
			}
			count := 1
			if fault == "always pending" {
				count = 64
			}
			for i := 0; i < count; i++ {
				c, err := session.DraftCommand("resume-recovered-health", nil, challenge.ValidUntil)
				if err != nil {
					t.Fatal(err)
				}
				// Deliberately permissive semantic callback: transport itself
				// must refuse contradictory pending/health envelope shapes.
				_, err = session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, c), func(context.Context, hostoperation.MaintenanceCommandResult) error { return nil })
				if (err == nil) != (fault == "always pending") {
					t.Fatal("probe acceptance", err)
				}
			}
			if _, err := session.DraftCommand("resume-recovered-health", nil, challenge.ValidUntil); err == nil {
				t.Fatal("excess/failed probe permitted")
			}
			if peer.calls.Load() != int32(5+count) {
				t.Fatal("unexpected probe effect")
			}
		})
	}
}

func TestMaintenanceResumeSSHRefreshBindsNewRequest(t *testing.T) {
	grant, _, key := quiescenceGrantFixture(t)
	conn, access, peer := maintenanceSSHFixture(t, grant, key, "", true)
	signed := signedMaintenanceTransportFixture(t, grant, key, "restart")
	_, request := maintenanceTransportRequest(t, signed)
	session, err := OpenMaintenanceResume(context.Background(), conn, access, grant, key.Public().(ed25519.PublicKey), signed, access.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	challenge, _ := session.Challenge()
	command, err := session.DraftCommand("resume-begin", nil, challenge.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateResumeTransportFixture); err != nil {
		t.Fatal(err)
	}
	next := request
	next.IssuedAt, next.ValidUntil = time.Now().UTC(), next.ValidUntil.Add(time.Second)
	command, err = session.DraftCommand("refresh", signMaintenanceTransportRequest(t, key, next), challenge.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateResumeTransportFixture)
	if err != nil || result.RequestSHA256 == challenge.RequestSHA256 {
		t.Fatal("refresh did not replace request", err)
	}
	command, err = session.DraftCommand("resume-engine", nil, next.ValidUntil)
	if err != nil || command.RequestSHA256 != result.RequestSHA256 {
		t.Fatal("next command lost refreshed binding", err)
	}
	command.RequestSHA256 = challenge.RequestSHA256
	if _, err := session.Exchange(context.Background(), signMaintenanceTransportCommand(t, key, command), validateResumeTransportFixture); err == nil || peer.calls.Load() != 2 {
		t.Fatal("old request reached host after refresh")
	}
}
