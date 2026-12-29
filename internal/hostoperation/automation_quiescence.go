// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// AutomationQuiescenceObservation is a read-only host observation, not an
// operation permit. The controller must continuously own this environment's
// cloud lock before requesting it and until its mutations are verified. An
// expired cloud lease does not release the held cloud record. This result
// neither clears interrupted attempts nor stops the normal PITR worker.
type AutomationQuiescenceObservation struct {
	Schema                     string               `json:"schema"`
	AuthorizationSHA256        string               `json:"authorizationSHA256"`
	Control                    hostlock.Target      `json:"control"`
	Resources                  BootResourceIdentity `json:"resources"`
	StorageConfigurationSHA256 string               `json:"storageConfigurationSHA256"`
	RecordsSHA256              string               `json:"recordsSHA256"`
	CompletedRuns              int                  `json:"completedRuns"`
	ObservedAt                 time.Time            `json:"observedAt"`
	ValidUntil                 time.Time            `json:"validUntil"`
}

type automationQuiescenceReader interface {
	ObservePBMStorage(context.Context) (hostmongo.PBMStorageSnapshot, error)
	CheckAvailability(context.Context, hostmongo.Timestamp) error
	Recheck(context.Context) error
}

// No pending command is inferred safe merely because PBM has not created a
// lock yet. Both local attempt history and live PBM operation locks must agree.
func observeQuiescentAutomation(ctx context.Context, gate *automationGate, root *os.Root, desired host.PBMStorageConfiguration, reader automationQuiescenceReader) (automationRecordSet, error) {
	records, _, err := observeQuiescentAutomationStep(ctx, gate, root, desired, reader)
	return records, err
}

// observeQuiescentAutomationStep also returns the number of the check that
// refused (0 on success), for a fixed-number diagnosis without host text.
func observeQuiescentAutomationStep(ctx context.Context, gate *automationGate, root *os.Root, desired host.PBMStorageConfiguration, reader automationQuiescenceReader) (automationRecordSet, int, error) {
	fail := func(step int) (automationRecordSet, int, error) {
		return automationRecordSet{}, step, hostlock.ErrUnavailable
	}
	if gate.check(ctx) != nil || reader == nil || reader.Recheck(ctx) != nil {
		return fail(11)
	}
	before, err := observeCompletedAutomationRecords(root, desired, walltime.Now())
	if err != nil {
		return fail(12)
	}
	storage, err := reader.ObservePBMStorage(ctx)
	if err != nil || storage.ConfigurationSHA256 != desired.SHA256() || storage.Epoch.Seconds == 0 {
		return fail(13)
	}
	if reader.CheckAvailability(ctx, storage.Epoch) != nil {
		return fail(14)
	}
	current, err := reader.ObservePBMStorage(ctx)
	if err != nil || current.ConfigID != storage.ConfigID || current.DocumentSHA256 != storage.DocumentSHA256 || current.ConfigurationSHA256 != storage.ConfigurationSHA256 || current.Epoch != storage.Epoch {
		return fail(15)
	}
	if reader.CheckAvailability(ctx, current.Epoch) != nil {
		return fail(16)
	}
	after, err := observeCompletedAutomationRecords(root, desired, walltime.Now())
	if err != nil || before != after {
		return fail(17)
	}
	if reader.Recheck(ctx) != nil || gate.check(ctx) != nil {
		return fail(18)
	}
	return after, 0, nil
}

// AutomationQuiescenceStepError names, by number, the host check that refused
// an automation quiescence inspection. It carries no host or provider text and
// still matches hostlock.ErrUnavailable.
type AutomationQuiescenceStepError struct{ Step int }

// The inspect-automation-quiescence command exits with
// AutomationQuiescenceExitBase + Step when a numbered check refuses.
const (
	AutomationQuiescenceExitBase = 20
	MaxAutomationQuiescenceStep  = 18
)

func (e AutomationQuiescenceStepError) Error() string { return hostlock.ErrUnavailable.Error() }
func (e AutomationQuiescenceStepError) Unwrap() error { return hostlock.ErrUnavailable }

// InspectEnrolledAutomationQuiescence passes the same gate used by scheduled
// backup dispatch and canary writes. It writes no record and performs no repair,
// retry, service stop/start or provider mutation. Once it returns, exclusion
// depends on the caller retaining the live cloud ownership required above.
func InspectEnrolledAutomationQuiescence(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (result AutomationQuiescenceObservation, err error) {
	fail := func(step int) (AutomationQuiescenceObservation, error) {
		return AutomationQuiescenceObservation{}, AutomationQuiescenceStepError{step}
	}
	if ctx == nil || ctx.Err() != nil || root == nil {
		return fail(1)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	gate, err := acquireAutomationGate(ctx)
	if err != nil {
		return fail(2)
	}
	defer func() {
		if gate.close() != nil {
			result, err = fail(6)
		}
	}()
	d, err := openEnrolledDatabase(ctx, root, releaseKey, version, pin)
	if err != nil {
		return fail(3)
	}
	defer d.close()
	ctx, stop := context.WithDeadline(ctx, d.before.ValidUntil)
	defer stop()
	records, step, err := observeQuiescentAutomationStep(ctx, gate, root, d.desired, enrolledBackupReader{d})
	if err != nil {
		return fail(step)
	}
	after, err := d.after(ctx)
	if err != nil {
		return fail(4)
	}
	now := walltime.Now()
	if gate.check(ctx) != nil || now.Before(d.before.ObservedAt) || now.Before(after.ObservedAt) || !now.Before(d.before.ValidUntil) || !now.Before(after.ValidUntil) {
		return fail(5)
	}
	until := d.before.ValidUntil
	if after.ValidUntil.Before(until) {
		until = after.ValidUntil
	}
	config := d.proof.Configuration()
	return AutomationQuiescenceObservation{"HostAutomationQuiescenceV1", d.proof.SHA256(), config.Control, config.Resources, d.desired.SHA256(), records.Digest, records.CompletedRuns, now, until}, nil
}
