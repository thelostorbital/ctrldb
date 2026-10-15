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
	fail := func() (automationRecordSet, error) { return automationRecordSet{}, hostlock.ErrUnavailable }
	if gate.check(ctx) != nil || reader == nil || reader.Recheck(ctx) != nil {
		return fail()
	}
	before, err := observeCompletedAutomationRecords(root, desired, time.Now().UTC())
	if err != nil {
		return fail()
	}
	storage, err := reader.ObservePBMStorage(ctx)
	if err != nil || storage.ConfigurationSHA256 != desired.SHA256() || storage.Epoch.Seconds == 0 || reader.CheckAvailability(ctx, storage.Epoch) != nil {
		return fail()
	}
	current, err := reader.ObservePBMStorage(ctx)
	if err != nil || current.ConfigID != storage.ConfigID || current.DocumentSHA256 != storage.DocumentSHA256 || current.ConfigurationSHA256 != storage.ConfigurationSHA256 || current.Epoch != storage.Epoch || reader.CheckAvailability(ctx, current.Epoch) != nil {
		return fail()
	}
	after, err := observeCompletedAutomationRecords(root, desired, time.Now().UTC())
	if err != nil || before != after || reader.Recheck(ctx) != nil || gate.check(ctx) != nil {
		return fail()
	}
	return after, nil
}

// InspectEnrolledAutomationQuiescence passes the same gate used by scheduled
// backup dispatch and canary writes. It writes no record and performs no repair,
// retry, service stop/start or provider mutation. Once it returns, exclusion
// depends on the caller retaining the live cloud ownership required above.
func InspectEnrolledAutomationQuiescence(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (result AutomationQuiescenceObservation, err error) {
	fail := func() (AutomationQuiescenceObservation, error) {
		return AutomationQuiescenceObservation{}, hostlock.ErrUnavailable
	}
	if ctx == nil || ctx.Err() != nil || root == nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	gate, err := acquireAutomationGate(ctx)
	if err != nil {
		return fail()
	}
	defer func() {
		if gate.close() != nil {
			result, err = fail()
		}
	}()
	d, err := openEnrolledDatabase(ctx, root, releaseKey, version, pin)
	if err != nil {
		return fail()
	}
	defer d.close()
	ctx, stop := context.WithDeadline(ctx, d.before.ValidUntil)
	defer stop()
	records, err := observeQuiescentAutomation(ctx, gate, root, d.desired, enrolledBackupReader{d})
	if err != nil {
		return fail()
	}
	after, err := d.after(ctx)
	now := time.Now().UTC()
	if err != nil || gate.check(ctx) != nil || now.Before(d.before.ObservedAt) || now.Before(after.ObservedAt) || !now.Before(d.before.ValidUntil) || !now.Before(after.ValidUntil) {
		return fail()
	}
	until := d.before.ValidUntil
	if after.ValidUntil.Before(until) {
		until = after.ValidUntil
	}
	config := d.proof.Configuration()
	return AutomationQuiescenceObservation{"HostAutomationQuiescenceV1", d.proof.SHA256(), config.Control, config.Resources, d.desired.SHA256(), records.Digest, records.CompletedRuns, now, until}, nil
}
