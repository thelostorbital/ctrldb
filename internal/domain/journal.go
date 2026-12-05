// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/redact"
)

// JournalSchemaV1 is the first durable operation-journal schema.
const JournalSchemaV1 = "JournalEntryV1"

var (
	// ErrInvalidJournalEntryKind is returned for an unknown journal entry kind.
	ErrInvalidJournalEntryKind = errors.New("invalid journal entry kind")
	// ErrInvalidStepOutcome is returned for an unknown durable step outcome.
	ErrInvalidStepOutcome = errors.New("invalid step outcome")
)

type BootstrapLifecycleState string

const (
	BootstrapLifecycleLocalSealed        BootstrapLifecycleState = "S0 LOCAL_SEALED"
	BootstrapLifecycleAuditDurable       BootstrapLifecycleState = "S1 AUDIT_HANDOFF_DURABLE"
	BootstrapLifecyclePrelockOwner       BootstrapLifecycleState = "S2 PRELOCK_OWNER"
	BootstrapLifecycleControlVerified    BootstrapLifecycleState = "S3 CONTROL_VERIFIED"
	BootstrapLifecycleNormalLockAdopted  BootstrapLifecycleState = "S4 NORMAL_LOCK_ADOPTED"
	BootstrapLifecycleRetentionLocked    BootstrapLifecycleState = "S5 RETENTION_LOCKED_PONR"
	BootstrapLifecycleFoundationLocked   BootstrapLifecycleState = "S6 FOUNDATION_LOCKED"
	BootstrapLifecycleExecuting          BootstrapLifecycleState = "S7 EXECUTING"
	BootstrapLifecycleDrainingOrTerminal BootstrapLifecycleState = "S8 DRAINING_OR_TERMINAL"
)

func (state BootstrapLifecycleState) Valid() bool {
	return state.order() >= 0
}

func (state BootstrapLifecycleState) order() int {
	switch state {
	case BootstrapLifecycleLocalSealed:
		return 0
	case BootstrapLifecycleAuditDurable:
		return 1
	case BootstrapLifecyclePrelockOwner:
		return 2
	case BootstrapLifecycleControlVerified:
		return 3
	case BootstrapLifecycleNormalLockAdopted:
		return 4
	case BootstrapLifecycleRetentionLocked:
		return 5
	case BootstrapLifecycleFoundationLocked:
		return 6
	case BootstrapLifecycleExecuting:
		return 7
	case BootstrapLifecycleDrainingOrTerminal:
		return 8
	default:
		return -1
	}
}

func (state BootstrapLifecycleState) Next(next BootstrapLifecycleState) bool {
	return state.order() >= 0 && next.order() == state.order()+1
}

// JournalEntryKind distinguishes lifecycle transitions from step outcomes.
type JournalEntryKind string

const (
	JournalEntryTransition          JournalEntryKind = "transition"
	JournalEntryStep                JournalEntryKind = "step"
	JournalEntryCancellationRequest JournalEntryKind = "cancellation-request"
	JournalEntryBootstrapLifecycle  JournalEntryKind = "bootstrap-lifecycle"
)

// Valid reports whether kind is part of the closed journal schema.
func (kind JournalEntryKind) Valid() bool {
	return kind == JournalEntryTransition || kind == JournalEntryStep ||
		kind == JournalEntryCancellationRequest || kind == JournalEntryBootstrapLifecycle
}

// MarshalText implements encoding.TextMarshaler.
func (kind JournalEntryKind) MarshalText() ([]byte, error) {
	if !kind.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidJournalEntryKind, kind)
	}

	return []byte(kind), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (kind *JournalEntryKind) UnmarshalText(text []byte) error {
	if kind == nil {
		return fmt.Errorf("%w: nil destination", ErrInvalidJournalEntryKind)
	}

	parsed := JournalEntryKind(text)
	if !parsed.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidJournalEntryKind, text)
	}
	*kind = parsed

	return nil
}

// StepOutcome is the observed result of one durable step attempt.
type StepOutcome string

const (
	StepDone    StepOutcome = "DONE"
	StepFailed  StepOutcome = "FAILED"
	StepUnknown StepOutcome = "UNKNOWN"
)

// Valid reports whether outcome is part of the closed journal schema.
func (outcome StepOutcome) Valid() bool {
	return outcome == StepDone || outcome == StepFailed || outcome == StepUnknown
}

// MarshalText implements encoding.TextMarshaler.
func (outcome StepOutcome) MarshalText() ([]byte, error) {
	if !outcome.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidStepOutcome, outcome)
	}

	return []byte(outcome), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (outcome *StepOutcome) UnmarshalText(text []byte) error {
	if outcome == nil {
		return fmt.Errorf("%w: nil destination", ErrInvalidStepOutcome)
	}

	parsed := StepOutcome(text)
	if !parsed.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidStepOutcome, text)
	}
	*outcome = parsed

	return nil
}

// JournalEntry is one immutable boundary record in an operation stream.
type JournalEntry struct {
	Schema             string                      `json:"schema"`
	OperationID        string                      `json:"operationId"`
	PlanID             string                      `json:"planId"`
	ContractHash       string                      `json:"contractHash"`
	Sequence           uint64                      `json:"sequence"`
	Kind               JournalEntryKind            `json:"kind"`
	RecordedAt         time.Time                   `json:"recordedAt"`
	OperationState     OperationState              `json:"operationState"`
	BootstrapLifecycle *BootstrapLifecycleState    `json:"bootstrapLifecycle,omitempty"`
	Step               *JournalStep                `json:"step,omitempty"`
	Pause              *JournalPause               `json:"pause,omitempty"`
	Cancellation       *JournalCancellationRequest `json:"cancellation,omitempty"`
}

// JournalCancellationRequest is the durable proof that an unsafe-boundary
// cancellation was requested and which fail-closed route must be honored.
type JournalCancellationRequest struct {
	RequestedAt           time.Time           `json:"requestedAt"`
	CurrentStepID         string              `json:"currentStepId"`
	ExecutionContractHash string              `json:"executionContractHash"`
	MutationObservation   MutationObservation `json:"mutationObservation"`
	RequiredRoute         OperationState      `json:"requiredRoute"`
}

// JournalStep records one observed attempt without persisting raw output.
type JournalStep struct {
	ID                string            `json:"id"`
	Outcome           StepOutcome       `json:"outcome"`
	ExecutingIdentity ExecutionIdentity `json:"executingIdentity"`
	Attempt           uint32            `json:"attempt"`
	StartedAt         time.Time         `json:"startedAt"`
	EndedAt           *time.Time        `json:"endedAt,omitempty"`
	MutationOccurred  bool              `json:"mutationOccurred"`
	ResultSummary     redact.Text       `json:"resultSummary"`
}

// JournalPause records all state needed to review and safely resume a pause.
// MutationOccurred is deliberately not optional: false is meaningful durable
// evidence that cancellation may terminate without rollback.
type JournalPause struct {
	PausedAt           time.Time   `json:"pausedAt"`
	PauseReason        redact.Text `json:"pauseReason"`
	MutationOccurred   bool        `json:"mutationOccurred"`
	ResumeBy           time.Time   `json:"resumeBy"`
	ReapprovalRequired bool        `json:"reapprovalRequired"`
}
