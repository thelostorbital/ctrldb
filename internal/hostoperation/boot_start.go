// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/hex"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// BootStartResult is an account of verified effects in the current boot. It
// cannot authorize a retry, recovery, ownership release or container mutation.
type BootStartResult struct {
	Schema              string                     `json:"schema"`
	BootID              string                     `json:"bootId"`
	AuthorizationSHA256 string                     `json:"authorizationSHA256"`
	EngineSHA256        string                     `json:"engineSHA256"`
	Loaded              []hostsystemd.LoadReceipt  `json:"loaded"`
	Started             []hostsystemd.StartReceipt `json:"started"`
	Health              DatabaseHealthObservation  `json:"health"`
	CompletedAt         time.Time                  `json:"completedAt"`
}

type bootStartup struct {
	mu            sync.Mutex
	failed        bool
	gate          *automationGate
	native        *bootHostCustody
	root          *os.Root
	releaseKey    []byte
	version, pin  string
	enrollment    map[string]enrollmentFileRecord
	activation    activationHistory
	files         host.EngineFiles
	journal       *bootJournal
	cloud         automationLockObservation
	metadata, api *http.Client
	manager       string
	loads         []hostsystemd.LoadReceipt
	completed     []hostsystemd.StartReceipt
	queued        *hostsystemd.StartReceipt
	resume        *maintenanceResumeSession
}

// boundToResume reports the fixed facts check requires of a resumed boot,
// without its live reads. The caller holds a.mu.
func (a *bootStartup) boundToResume(s *maintenanceResumeSession) bool {
	return !a.failed && s != nil && a.resume == s && a.journal != nil &&
		a.journal.resume == s && s.bootJournal == a.journal && a.native == s.native &&
		a.root == s.root && a.gate == s.gate && a.files.SHA256() == s.expected.engine.SHA256()
}

// readyToRecord is check for a caller that writes a boot record next: the
// record's own fence repeats every live read immediately before the write.
func (a *bootStartup) readyToRecord(s *maintenanceResumeSession) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.boundToResume(s)
}

// check is called before every manager effect. Local descriptors and the
// original enrolled records remain pinned; the cloud lock is re-read under the
// same gate each time. A new released generation is not adopted.
func (a *bootStartup) check(ctx context.Context) error {
	if a == nil {
		return errBootAuthorization
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	fail := func() error { a.failed = true; return errBootAuthorization }
	if a.resume != nil {
		if ctx == nil || ctx.Err() != nil || !a.boundToResume(a.resume) ||
			!a.journal.effectFence(ctx) || a.journal.revalidate() != nil {
			return fail()
		}
		return nil
	}
	if a.failed || a.journal == nil || a.native == nil || ctx == nil || ctx.Err() != nil || a.gate.check(ctx) != nil || !noMaintenanceFence(a.root, a.journal.authorizationSHA) || revalidateBootEnrollment(a.root, a.enrollment) != nil || a.activation.revalidate(a.root) != nil || a.journal.revalidate() != nil {
		return fail()
	}
	if a.native == nil || a.native.configuration.revalidate(ctx) != nil || a.native.runtime.Revalidate(ctx) != nil || a.native.volume.Revalidate(ctx) != nil {
		return fail()
	}
	now := walltime.Now()
	if !now.Before(a.native.observation.ValidUntil.Add(-5 * time.Second)) {
		if a.native.revalidate(ctx) != nil {
			return fail()
		}
	}
	c := a.native.proof.Configuration()
	observation, err := observeAutomationLock(ctx, c.Control, c.Resources, a.metadata, a.api)
	if err != nil || observation.generation != a.cloud.generation || observation.digest != a.cloud.digest || !observation.fresh(c.Control, walltime.Now()) || a.gate.check(ctx) != nil || a.native.configuration.revalidate(ctx) != nil || a.native.runtime.Revalidate(ctx) != nil || a.native.volume.Revalidate(ctx) != nil || a.journal.revalidate() != nil {
		return fail()
	}
	return nil
}

func (a *bootStartup) BeforeLoad(ctx context.Context, digest, manager string) error {
	if a == nil || a.journal == nil || a.journal.next != 1 || digest != a.files.SHA256() || !managerIdentity.MatchString(manager) || len(manager) > 128 || a.check(ctx) != nil {
		return errBootAuthorization
	}
	a.manager = manager
	return a.journal.record(ctx, bootStep{Step: "load-intent", Manager: manager, ObservedAt: walltime.Now()})
}
func (a *bootStartup) Revalidate(ctx context.Context) error {
	if a == nil || a.manager == "" {
		return errBootAuthorization
	}
	return a.check(ctx)
}
func (a *bootStartup) RecordLoaded(ctx context.Context, r hostsystemd.LoadReceipt) error {
	if a == nil || a.journal == nil || a.manager == "" || (a.journal.next != 2 && a.journal.next != 3) || !r.ValidFor(a.files) || r.Manager != a.manager || len(a.loads) != a.journal.next-2 || r.Unit != []string{a.files.ContainerdUnitName(), a.files.UnitName()}[len(a.loads)] || r.ObservedAt.After(walltime.Now()) {
		return errBootAuthorization
	}
	step := bootStep{Step: bootSteps[a.journal.next], Manager: a.manager, Unit: r.Unit, Load: &r, ObservedAt: r.ObservedAt}
	if a.journal.recordOutcome(ctx, step) != nil {
		return errBootAuthorization
	}
	a.loads = append(a.loads, r)
	return nil
}
func (a *bootStartup) BeforeStart(ctx context.Context, digest, manager string, units []string) error {
	if a == nil || a.journal == nil || a.journal.next != 4 || digest != a.files.SHA256() || manager != a.manager || !slices.Equal(units, []string{a.files.ContainerdUnitName(), a.files.UnitName()}) || len(a.loads) != 2 || !a.loads[0].Referenced || !a.loads[0].SettingsVerified || !a.loads[1].Referenced || !a.loads[1].SettingsVerified || a.check(ctx) != nil {
		return errBootAuthorization
	}
	return a.journal.record(ctx, bootStep{Step: "start-intent", Manager: a.manager, ObservedAt: walltime.Now()})
}
func (a *bootStartup) BeforeUnit(ctx context.Context, unit string) error {
	if a == nil || a.journal == nil || (a.journal.next != 5 && a.journal.next != 8) || len(a.completed) != (a.journal.next-5)/3 || unit != []string{a.files.ContainerdUnitName(), a.files.UnitName()}[len(a.completed)] || a.queued != nil || (len(a.completed) > 0 && (!a.completed[0].RunningVerified || a.completed[0].Result != "done")) || a.check(ctx) != nil {
		return errBootAuthorization
	}
	return a.journal.record(ctx, bootStep{Step: bootSteps[a.journal.next], Manager: a.manager, Unit: unit, ObservedAt: walltime.Now()})
}
func (a *bootStartup) RecordQueued(ctx context.Context, r hostsystemd.StartReceipt) error {
	if a == nil || a.journal == nil || (a.journal.next != 6 && a.journal.next != 9) || len(a.completed) != (a.journal.next-6)/3 || a.queued != nil || !a.validStartReceipt(r, false) {
		return errBootAuthorization
	}
	if a.journal.recordOutcome(ctx, bootStep{Step: bootSteps[a.journal.next], Manager: a.manager, Unit: r.Unit, Start: &r, ObservedAt: r.ObservedAt}) != nil {
		return errBootAuthorization
	}
	a.queued = &r
	return nil
}
func (a *bootStartup) RecordCompleted(ctx context.Context, r hostsystemd.StartReceipt) error {
	if a == nil || a.journal == nil || (a.journal.next != 7 && a.journal.next != 10) || len(a.completed) != (a.journal.next-7)/3 || a.queued == nil || !a.validStartReceipt(r, true) || r.JobID != a.queued.JobID || r.JobPath != a.queued.JobPath || r.ObservedAt.Before(a.queued.ObservedAt) {
		return errBootAuthorization
	}
	if a.journal.recordOutcome(ctx, bootStep{Step: bootSteps[a.journal.next], Manager: a.manager, Unit: r.Unit, Start: &r, ObservedAt: r.ObservedAt}) != nil {
		return errBootAuthorization
	}
	a.queued = nil
	a.completed = append(a.completed, r)
	return nil
}
func (a *bootStartup) validStartReceipt(r hostsystemd.StartReceipt, completed bool) bool {
	if len(a.completed) > 1 || r.Schema != "HostUnitStartV1" || r.EngineSHA256 != a.files.SHA256() || r.Manager != a.manager || r.Unit != []string{a.files.ContainerdUnitName(), a.files.UnitName()}[len(a.completed)] || r.JobID == 0 || r.JobPath != "/org/freedesktop/systemd1/job/"+bootNumber(r.JobID) || r.ObservedAt.IsZero() || r.ObservedAt.Location() != time.UTC || r.ObservedAt.After(walltime.Now()) {
		return false
	}
	if !completed {
		return r.Result == "" && !r.RunningVerified && r.MainPID == 0 && r.InvocationID == ""
	}
	if r.Result == "done" && r.RunningVerified && r.MainPID > 1 {
		id, err := hex.DecodeString(r.InvocationID)
		return err == nil && len(id) == 16 && hex.EncodeToString(id) == r.InvocationID && strings.Trim(r.InvocationID, "0") != ""
	}
	return slices.Contains([]string{"done", "canceled", "timeout", "failed", "dependency", "skipped"}, r.Result) && !r.RunningVerified && r.MainPID == 0 && r.InvocationID == ""
}
func bootNumber(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

// StartEnrolledBoot is the only boot-unit entry point. It keeps the shared
// automation gate, released cloud owner, original activation, native runtime,
// volume and configuration custody through the actual systemd calls and health
// confirmation. Every unknown or interrupted effect remains in the journal.
func StartEnrolledBoot(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (BootStartResult, error) {
	fail := func() (BootStartResult, error) { return BootStartResult{}, errBootAuthorization }
	if ctx == nil || ctx.Err() != nil || root == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Minute)
	defer cancel()
	gate, err := acquireAutomationGate(ctx)
	if err != nil {
		return fail()
	}
	defer func() { _ = gate.close() }()
	proof, enrollment, activation, err := loadActivatedBoot(root, pin, walltime.Now())
	if err != nil || root.Name() != proof.grant.Configuration.StackDirectory || !noMaintenanceFence(root, proof.SHA256()) {
		return fail()
	}
	native, err := proof.retainHost(ctx, root, releaseKey, version)
	if err != nil {
		return fail()
	}
	defer native.close()
	c := proof.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		return fail()
	}
	files, err := host.RenderEngine(layout)
	if err != nil || files.SHA256() != c.EngineSHA256 || files.RuntimeSHA256() != c.RuntimeSHA256 {
		return fail()
	}
	metadata, api := metadataClient(), escrowAPIClient()
	defer metadata.CloseIdleConnections()
	defer api.CloseIdleConnections()
	cloud, err := observeAutomationLock(ctx, c.Control, c.Resources, metadata, api)
	if err != nil || revalidateBootEnrollment(root, enrollment) != nil || activation.revalidate(root) != nil || !noMaintenanceFence(root, proof.SHA256()) || gate.check(ctx) != nil || native.revalidate(ctx) != nil {
		return fail()
	}
	bootID, err := currentBootID()
	if err != nil || bootID == activation.bootID {
		return fail()
	}
	// Opening the bus is read-only. Avoid creating an interrupted boot record
	// merely because PID 1's socket was unavailable during early boot.
	client, err := hostsystemd.Open(ctx)
	if err != nil {
		return fail()
	}
	defer client.Close()
	journal, err := newBootJournal(ctx, gate, root, bootID, proof.SHA256(), files)
	if err != nil {
		return fail()
	}
	defer journal.close()
	a := &bootStartup{gate: gate, native: native, root: root, releaseKey: releaseKey, version: version, pin: pin, enrollment: enrollment, activation: activation, files: files, journal: journal, cloud: cloud, metadata: metadata, api: api}
	loaded, err := client.ReferenceInstalledEngine(ctx, files, a)
	if err != nil {
		return fail()
	}
	defer loaded.Close()
	if !slices.Equal(loaded.Receipts(), a.loads) || len(a.loads) != 2 || a.check(ctx) != nil {
		return fail()
	}
	running, err := loaded.StartUnits(ctx, a)
	if err != nil {
		return fail()
	}
	defer running.Close()
	if running.Revalidate(ctx) != nil || !slices.Equal(running.Receipts(), a.completed) || len(a.completed) != 2 || a.check(ctx) != nil {
		return fail()
	}
	deadline := time.Now().Add(2 * time.Minute)
	var health DatabaseHealthObservation
	for {
		if a.check(ctx) != nil {
			return fail()
		}
		health, err = InspectEnrolledDatabaseHealth(ctx, root, releaseKey, version, pin)
		if err == nil && health.AuthorizationSHA256 == proof.SHA256() && health.PrimaryAvailable && health.PBMAgentAvailable && health.PBMStorageReachable && health.PBMStorageConfigured {
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fail()
		}
		select {
		case <-ctx.Done():
			return fail()
		case <-time.After(5 * time.Second):
		}
	}
	if a.check(ctx) != nil || journal.record(ctx, bootStep{Step: "health", Manager: a.manager, Health: &health, ObservedAt: walltime.Now()}) != nil || running.Revalidate(ctx) != nil || a.check(ctx) != nil {
		return fail()
	}
	completedAt := walltime.Now()
	if journal.record(ctx, bootStep{Step: "complete", Manager: a.manager, ObservedAt: completedAt}) != nil || journal.revalidate() != nil || verifyBootHistory(journal.child, bootID, proof.SHA256(), files, walltime.Now()) != nil {
		return fail()
	}
	return BootStartResult{"HostBootStartResultV1", bootID, proof.SHA256(), files.SHA256(), slices.Clone(a.loads), slices.Clone(a.completed), health, completedAt}, nil
}

var _ hostsystemd.LoadAuthority = (*bootStartup)(nil)
var _ hostsystemd.StartAuthority = (*bootStartup)(nil)
