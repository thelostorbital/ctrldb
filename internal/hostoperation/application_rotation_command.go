// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"crypto/ed25519"
	"time"
)

const MaxApplicationRotationCommandBytes = 2*MaxApplicationRotationEnvelopeBytes + 4096

// ApplicationRotationChallenge starts the signed command/result chain. Its
// schema distinguishes read-only and lifecycle routes; it grants no authority.
type ApplicationRotationChallenge struct {
	Schema        string    `json:"schema"`
	OperationID   string    `json:"operationId"`
	RequestSHA256 string    `json:"requestSHA256"`
	Nonce         string    `json:"nonce"`
	IssuedAt      time.Time `json:"issuedAt"`
	ValidUntil    time.Time `json:"validUntil"`
}

// ApplicationRotationCommand authenticates one fixed custody or lifecycle step.
// The selected route, policy and native admission independently restrict effects.
// Payload preserves signed request or evidence bytes; it never contains secrets.
type ApplicationRotationCommand struct {
	Schema         string    `json:"schema"`
	OperationID    string    `json:"operationId"`
	RequestSHA256  string    `json:"requestSHA256"`
	ChallengeNonce string    `json:"challengeNonce"`
	Sequence       uint64    `json:"sequence"`
	PreviousSHA256 string    `json:"previousSHA256"`
	Kind           string    `json:"kind"`
	Payload        []byte    `json:"payload"`
	IssuedAt       time.Time `json:"issuedAt"`
	ValidUntil     time.Time `json:"validUntil"`
}

type ApplicationRotationCommandEnvelope struct {
	Schema    string `json:"schema"`
	Command   []byte `json:"command"`
	Signature []byte `json:"signature"`
}

// ApplicationRotationCommandResult acknowledges a host step on its bound route.
// Receipt bytes are evidence only, never a transferable custody handle.
type ApplicationRotationCommandResult struct {
	Schema         string    `json:"schema"`
	OperationID    string    `json:"operationId"`
	RequestSHA256  string    `json:"requestSHA256"`
	ChallengeNonce string    `json:"challengeNonce"`
	Sequence       uint64    `json:"sequence"`
	CommandSHA256  string    `json:"commandSHA256"`
	Kind           string    `json:"kind"`
	Receipt        []byte    `json:"receipt"`
	CompletedAt    time.Time `json:"completedAt"`
}

func ApplicationRotationCommandSigningBytes(command []byte) []byte {
	return append([]byte("CtrlDB Host Application Rotation Command V1\n"), command...)
}

// VerifyApplicationRotationCommand authenticates detached command bytes only. It does
// not establish live ownership, a session sequence or permission for an effect.
func VerifyApplicationRotationCommand(raw []byte, key ed25519.PublicKey, now time.Time) (ApplicationRotationCommand, string, error) {
	fail := func() (ApplicationRotationCommand, string, error) {
		return ApplicationRotationCommand{}, "", ErrApplicationRotationRequest
	}
	if len(key) != ed25519.PublicKeySize || len(raw) == 0 || len(raw) > MaxApplicationRotationCommandBytes || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	var envelope ApplicationRotationCommandEnvelope
	if !decodeExactMaintenance(raw, &envelope) || envelope.Schema != "HostApplicationRotationCommandEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize || !ed25519.Verify(key, ApplicationRotationCommandSigningBytes(envelope.Command), envelope.Signature) {
		return fail()
	}
	var command ApplicationRotationCommand
	if !decodeExactMaintenance(envelope.Command, &command) || command.Schema != "HostApplicationRotationCommandV1" || !operationPattern.MatchString(command.OperationID) || !hashPattern.MatchString(command.RequestSHA256) || !hashPattern.MatchString(command.ChallengeNonce) || !hashPattern.MatchString(command.PreviousSHA256) || command.Sequence < 1 || command.Sequence > 256 || command.IssuedAt.IsZero() || command.IssuedAt.Location() != time.UTC || command.ValidUntil.Location() != time.UTC || now.Before(command.IssuedAt) || !now.Before(command.ValidUntil) || command.ValidUntil.After(command.IssuedAt.Add(ApplicationRotationRequestLifetime)) {
		return fail()
	}
	switch command.Kind {
	case "begin", "revalidate", "recovery", "publication", "handover", "prepare", "publish", "schedule-grace", "retire-now", "finish":
		if command.Payload != nil {
			return fail()
		}
	case "refresh":
		if len(command.Payload) == 0 || len(command.Payload) > MaxApplicationRotationEnvelopeBytes {
			return fail()
		}
	case "controller-evidence":
		if len(command.Payload) == 0 || len(command.Payload) > MaxApplicationRotationEvidenceBytes {
			return fail()
		}
	case "retirement-evidence":
		if len(command.Payload) == 0 || len(command.Payload) > MaxApplicationRotationRetirementEvidenceBytes {
			return fail()
		}
	case "grace-delegation":
		if len(command.Payload) == 0 || len(command.Payload) > MaxApplicationGraceDelegationBytes {
			return fail()
		}
	case "restart-acknowledgement":
		if len(command.Payload) == 0 || len(command.Payload) > MaxApplicationRotationRestartBytes {
			return fail()
		}
	default:
		return fail()
	}
	return command, maintenanceDigest(envelope.Command), nil
}

// ApplicationRotationReceiptLimit bounds reports containing up to eight original
// user pairs. Retirement also includes the exact desired user inventory.
func ApplicationRotationReceiptLimit(kind string) int {
	if kind == "handover" || kind == "prepare" || kind == "schedule-grace" || kind == "retire-now" {
		return 128 << 10
	}
	if kind == "publication" {
		return 64 << 10
	}
	return 16 << 10
}

// ApplicationRotationResultLimit includes base64 encoding and chain fields.
func ApplicationRotationResultLimit(kind string) int {
	if kind == "handover" || kind == "prepare" || kind == "schedule-grace" || kind == "retire-now" {
		return 256 << 10
	}
	if kind == "publication" {
		return 128 << 10
	}
	return 32 << 10
}
