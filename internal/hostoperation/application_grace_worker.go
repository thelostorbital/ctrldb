// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const graceWorkerDirectory = "application-grace-work"

type ApplicationGraceWorkerResult struct {
	Schema     string    `json:"schema"`
	Status     string    `json:"status"`
	User       string    `json:"user,omitempty"`
	RecentUse  bool      `json:"recentUse"`
	ObservedAt time.Time `json:"observedAt"`
}

type graceWorkerDirectories struct {
	parent, connections, dispatches *os.Root
	identities                      [3]os.FileInfo
}

// prepareGraceWorkerDirectories is activation-only and create-only. A partial
// tree remains for investigation; later activation never adopts or repairs it.
func prepareGraceWorkerDirectories(root *os.Root) error {
	if root == nil || root.Mkdir(graceWorkerDirectory, 0700) != nil || syncRoot(root) != nil {
		return ErrApplicationRotationRequest
	}
	info, err := root.Lstat(graceWorkerDirectory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return ErrApplicationRotationRequest
	}
	parent, err := root.OpenRoot(graceWorkerDirectory)
	if err != nil {
		return ErrApplicationRotationRequest
	}
	defer func() { _ = parent.Close() }()
	opened, err := parent.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !hostfs.RootOwnedByCurrentUser(parent) {
		return ErrApplicationRotationRequest
	}
	for _, name := range []string{"connections", "dispatches"} {
		if parent.Mkdir(name, 0700) != nil || syncRoot(parent) != nil {
			return ErrApplicationRotationRequest
		}
	}
	d, err := openGraceWorkerDirectories(root)
	if err != nil {
		return err
	}
	d.close()
	return nil
}

func openGraceWorkerDirectories(root *os.Root) (*graceWorkerDirectories, error) {
	if root == nil {
		return nil, ErrApplicationRotationRequest
	}
	d := &graceWorkerDirectories{}
	fail := func() (*graceWorkerDirectories, error) { d.close(); return nil, ErrApplicationRotationRequest }
	for index, name := range []string{graceWorkerDirectory, "connections", "dispatches"} {
		base := root
		if index > 0 {
			base = d.parent
		}
		info, err := base.Lstat(name)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return fail()
		}
		child, err := base.OpenRoot(name)
		if err != nil {
			return fail()
		}
		if index == 0 {
			d.parent = child
		}
		if index == 1 {
			d.connections = child
		}
		if index == 2 {
			d.dispatches = child
		}
		opened, err := child.Stat(".")
		if err != nil || !os.SameFile(info, opened) || !hostfs.RootOwnedByCurrentUser(child) {
			return fail()
		}
		d.identities[index] = opened
	}
	if d.check(root) != nil {
		return fail()
	}
	return d, nil
}
func (d *graceWorkerDirectories) close() {
	if d == nil {
		return
	}
	for _, root := range []*os.Root{d.dispatches, d.connections, d.parent} {
		if root != nil {
			_ = root.Close()
		}
	}
}
func (d *graceWorkerDirectories) check(root *os.Root) error {
	if d == nil || root == nil || d.parent == nil || d.connections == nil || d.dispatches == nil {
		return ErrApplicationRotationRequest
	}
	handle, err := d.parent.Open(".")
	if err != nil {
		return ErrApplicationRotationRequest
	}
	entries, readErr := handle.ReadDir(3)
	closeErr := handle.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) != 2 {
		return ErrApplicationRotationRequest
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() != "connections" && e.Name() != "dispatches" {
			return ErrApplicationRotationRequest
		}
	}

	for index, name := range []string{graceWorkerDirectory, "connections", "dispatches"} {
		base := root
		if index > 0 {
			base = d.parent
		}
		info, err := base.Lstat(name)
		if err != nil || !os.SameFile(info, d.identities[index]) || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return ErrApplicationRotationRequest
		}
	}
	return nil
}

// RunEnrolledApplicationGrace can only consume an already installed complete
// signed schedule. It never schedules retirement, creates directories, extends
// interactive consent, restores missing metadata, or retries an ambiguous run.
// Timer installation and controller scheduling remain separate admission steps.
func RunEnrolledApplicationGrace(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (result ApplicationGraceWorkerResult, err error) {
	fail := func() (ApplicationGraceWorkerResult, error) {
		return ApplicationGraceWorkerResult{}, ErrApplicationRotationRequest
	}
	if ctx == nil || ctx.Err() != nil || root == nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	d, err := openEnrolledDatabase(ctx, root, releaseKey, version, pin)
	if err != nil {
		return fail()
	}
	defer d.close()
	guard, err := beginAutomationDispatch(ctx, d)
	if err != nil {
		return fail()
	}
	defer func() {
		if guard.gate.close() != nil {
			result = ApplicationGraceWorkerResult{}
			err = ErrApplicationRotationRequest
		}
	}()
	if graceScheduleAbsent(root) {
		if guard.check(ctx) != nil {
			return fail()
		}
		return ApplicationGraceWorkerResult{Schema: "HostApplicationGraceWorkerV1", Status: "not-scheduled", ObservedAt: walltime.Now()}, nil
	}
	raw, err := readEnrollmentFile(root, graceScheduleNames[0], 512<<10)
	if err != nil {
		return fail()
	}
	var record applicationGraceScheduleRecord
	if !decodeAutomationRecord(raw, &record) {
		return fail()
	}
	original, err := VerifyApplicationRotationEnvelope(root, pin, record.Retirement.RequestEnvelope, record.Retirement.RecordedAt)
	if err != nil {
		return fail()
	}
	history, err := loadApplicationAccessHistory(root, d.proof, d.records, original.request.Review.Observation.OriginalReceiptSHA256, walltime.Now())
	if err != nil {
		return fail()
	}
	schedule, err := loadApplicationGraceScheduledHistory(root, pin, d.proof.SHA256(), history, d.desired, walltime.Now())
	if err != nil {
		return fail()
	}
	dirs, err := openGraceWorkerDirectories(root)
	if err != nil {
		return fail()
	}
	defer dirs.close()
	journal, err := loadApplicationGraceDispatchJournal(dirs.dispatches, schedule.schedule.scope, walltime.Now())
	if err != nil {
		return fail()
	}
	use, err := readApplicationGraceHistory(ctx, dirs.connections, schedule.schedule.scope, walltime.Now())
	if err != nil {
		return fail()
	}
	a := &nativeGraceAuthority{database: d, guard: guard, access: history, schedule: schedule, dirs: dirs, journal: journal, use: use}
	if a.check(ctx) != nil {
		return fail()
	}
	if journal.terminal {
		return ApplicationGraceWorkerResult{"HostApplicationGraceWorkerV1", "scope-ended", schedule.schedule.scope.User, false, walltime.Now()}, nil
	}
	a.started = walltime.Now()
	if journal.begin(ctx, dirs.dispatches, a.started) != nil || a.check(ctx) != nil {
		return fail()
	}
	expected := hostmongo.ApplicationRetirementUser{User: schedule.schedule.desired.Old, RotationOperationID: schedule.schedule.intent.OperationID, LockAfter: schedule.schedule.intent.LockAfter}
	old, err := hostmongo.ObserveApplicationRetirementUser(ctx, d.id, d.ca, d.password, expected)
	if err != nil || old.UserID != schedule.schedule.scope.UserID || a.check(ctx) != nil {
		return fail()
	}
	if old.State == "authorizationLocked" {
		if journal.finish(dirs.dispatches, "scope-ended", "scope-ended", nil, walltime.Now()) != nil {
			return fail()
		}
		return ApplicationGraceWorkerResult{"HostApplicationGraceWorkerV1", "scope-ended", old.User, false, walltime.Now()}, nil
	}
	if !rotationSameUser(old, schedule.result.Scheduled.Old) || old.ObservedAt.Before(a.started) {
		return fail()
	}
	next, err := hostmongo.ObserveApplicationUser(ctx, d.id, d.ca, d.password, schedule.schedule.desired.New)
	if err != nil || !rotationSameUser(next, schedule.schedule.intent.New) || next.ObservedAt.Before(a.started) || a.check(ctx) != nil {
		return fail()
	}
	c, err := hostmongo.ObserveApplicationConnections(ctx, d.id, d.ca, d.password, old.User)
	if err != nil || c.StartedAt.Before(a.started) || use.observe(ctx, dirs.connections, c, walltime.Now()) != nil || a.check(ctx) != nil {
		return fail()
	}
	eligible, recent, err := use.eligibility(ctx, dirs.connections, walltime.Now())
	if err != nil {
		return fail()
	}
	reason := ""
	if !expected.LockAfter.Before(walltime.Now()) {
		reason = "grace-period"
	}
	if !eligible {
		reason = "history-warmup"
	}
	if recent {
		reason = "recent-use"
	}
	if reason != "" {
		if journal.finish(dirs.dispatches, "deferred", reason, nil, walltime.Now()) != nil {
			return fail()
		}
		return ApplicationGraceWorkerResult{"HostApplicationGraceWorkerV1", reason, old.User, recent, walltime.Now()}, nil
	}
	a.desired = hostmongo.ApplicationGraceReap{Users: schedule.schedule.desired.Users, Old: expected, New: schedule.schedule.desired.New, OldBefore: old, NewBefore: next}
	reaped, err := hostmongo.ReapApplicationGrace(ctx, d.id, d.ca, d.password, a.desired, a)
	if err != nil || a.reaped == nil || *a.reaped != reaped || a.check(ctx) != nil {
		return fail()
	}
	return ApplicationGraceWorkerResult{"HostApplicationGraceWorkerV1", "locked", old.User, false, walltime.Now()}, nil
}

type nativeGraceAuthority struct {
	database *enrolledDatabase
	guard    *automationDispatchGuard
	access   applicationAccessHistory
	schedule *applicationGraceScheduledHistory
	dirs     *graceWorkerDirectories
	journal  *applicationGraceDispatchJournal
	use      *applicationGraceHistory
	started  time.Time
	desired  hostmongo.ApplicationGraceReap
	reaped   *hostmongo.ApplicationGraceReaped
}

func (a *nativeGraceAuthority) check(ctx context.Context) error {
	if a == nil || ctx == nil || ctx.Err() != nil || a.database == nil || a.database.proof == nil || a.guard == nil || a.guard.database != a.database || a.schedule == nil || a.dirs == nil || a.journal == nil || a.use == nil || a.guard.check(ctx) != nil || a.access.revalidate(a.database.root) != nil || a.schedule.check(a.database.root) != nil || a.dirs.check(a.database.root) != nil || a.journal.check(a.dirs.dispatches) != nil || a.use.check(ctx, a.dirs.connections) != nil {
		return ErrApplicationRotationRequest
	}
	if a.schedule.schedule.scope.AuthorizationSHA256 != a.database.proof.SHA256() || a.use.scope != a.schedule.schedule.scope || a.journal.scope != a.schedule.schedule.scope {
		return ErrApplicationRotationRequest
	}
	return nil
}
func (a *nativeGraceAuthority) ObserveApplicationGraceConnections(ctx context.Context, c hostmongo.ApplicationConnections) error {
	if a.check(ctx) != nil || c.StartedAt.Before(a.started) || a.use.observe(ctx, a.dirs.connections, c, walltime.Now()) != nil {
		return ErrApplicationRotationRequest
	}
	eligible, _, err := a.use.eligibility(ctx, a.dirs.connections, walltime.Now())
	if err != nil || !eligible {
		return ErrApplicationRotationRequest
	}
	return a.check(ctx)
}
func (a *nativeGraceAuthority) BeforeApplicationGraceReap(ctx context.Context, i hostmongo.ApplicationGraceReapIntent) error {
	if a.check(ctx) != nil || a.journal.terminal || a.journal.current == nil || a.journal.mutation != nil || !a.matches(i, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	if a.journal.beforeMutation(ctx, a.dirs.dispatches, i) != nil {
		return ErrApplicationRotationRequest
	}
	return a.RevalidateApplicationGraceReap(ctx, i)
}
func (a *nativeGraceAuthority) RevalidateApplicationGraceReap(ctx context.Context, i hostmongo.ApplicationGraceReapIntent) error {
	if a.check(ctx) != nil || a.journal.mutation == nil || *a.journal.mutation != i || !a.matches(i, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	eligible, _, err := a.use.eligibility(ctx, a.dirs.connections, walltime.Now())
	if err != nil || !eligible {
		return ErrApplicationRotationRequest
	}
	return nil
}
func (a *nativeGraceAuthority) RecordApplicationGraceReaped(ctx context.Context, r hostmongo.ApplicationGraceReaped) error {
	if a == nil || a.reaped != nil || a.RevalidateApplicationGraceReap(ctx, r.Intent) != nil || !nativeGraceReapedMatches(a.schedule.schedule.scope, r, walltime.Now()) {
		return ErrApplicationRotationRequest
	}
	if a.journal.finish(a.dirs.dispatches, "locked", "locked", &r, walltime.Now()) != nil {
		return ErrApplicationRotationRequest
	}
	copy := r
	a.reaped = &copy
	return nil
}
func (a *nativeGraceAuthority) matches(i hostmongo.ApplicationGraceReapIntent, now time.Time) bool {
	if a == nil || a.schedule == nil || a.database == nil || a.database.proof == nil {
		return false
	}
	raw, err := json.Marshal(a.desired)
	s := a.schedule.schedule
	b := i.AdministrativeBoundary
	c := i.OldConnections
	if err != nil || i.ConfigurationSHA256 != maintenanceDigest(raw) || i.ReplicaSet != a.database.id.ReplicaSet || i.MemberDNS != a.database.id.MemberDNS || i.RotationOperationID != s.intent.OperationID || i.LockAfter != s.intent.LockAfter || !i.LockAfter.Before(i.StartedAt) || i.StartedAt.Location() != time.UTC || i.StartedAt.Before(a.started) || i.StartedAt.After(now) || !rotationSameUser(a.desired.OldBefore, a.schedule.result.Scheduled.Old) || !rotationSameUser(a.desired.NewBefore, s.intent.New) || i.Old.UserID != s.scope.UserID || i.New.UserID != s.intent.New.UserID || !rotationSameUser(i.Old, a.desired.OldBefore) || !rotationSameUser(i.New, a.desired.NewBefore) ||
		b.Schema != "HostApplicationAdministrativeBoundaryV1" || b.OperationID != a.database.proof.grant.OperationID || b.ReplicaSet != i.ReplicaSet || b.Node != i.MemberDNS || !hashPattern.MatchString(b.InventorySHA256) || strings.Trim(b.InventorySHA256, "0") == "" || b.ObservedAt.Location() != time.UTC || b.ValidUntil.Location() != time.UTC || b.ObservedAt.Before(a.started) || b.ObservedAt.After(i.StartedAt) || !now.Before(b.ValidUntil) || b.ValidUntil.After(b.ObservedAt.Add(30*time.Second)) ||
		c.ReplicaSet != i.ReplicaSet || c.Node != i.MemberDNS || c.User != s.scope.User || c.AuthDB != "admin" || c.Active != 0 || c.Idle != 0 || c.StartedAt.Location() != time.UTC || c.ObservedAt.Location() != time.UTC || c.StartedAt.Before(a.started) || c.ObservedAt.Before(c.StartedAt) || c.ObservedAt.After(i.StartedAt) {
		return false
	}
	for _, u := range []hostmongo.ApplicationUserState{i.Old, i.New} {
		if u.ObservedAt.Location() != time.UTC || u.ObservedAt.Before(a.started) || u.ObservedAt.After(i.StartedAt) {
			return false
		}
	}
	return true
}
func nativeGraceReapedMatches(scope applicationGraceHistoryScope, r hostmongo.ApplicationGraceReaped, now time.Time) bool {
	old := r.Old
	return old.User == scope.User && old.AuthDB == "admin" && old.UserID == scope.UserID && old.OperationID == r.Intent.Old.OperationID && old.State == "authorizationLocked" && hashPattern.MatchString(old.DocumentSHA256) && strings.Trim(old.DocumentSHA256, "0") != "" && old.DocumentSHA256 != r.Intent.Old.DocumentSHA256 && old.ObservedAt.Location() == time.UTC && !old.ObservedAt.Before(r.Intent.StartedAt) && !old.ObservedAt.After(now) && rotationSameUser(r.New, r.Intent.New) && r.New.ObservedAt.Location() == time.UTC && !r.New.ObservedAt.Before(old.ObservedAt) && !r.New.ObservedAt.After(now)
}

var _ hostmongo.ApplicationGraceReapAuthority = (*nativeGraceAuthority)(nil)

func graceScheduleAbsent(root *os.Root) bool {
	if root == nil {
		return false
	}
	dir, err := root.Open(".")
	if err != nil {
		return false
	}
	entries, readErr := dir.ReadDir(2049)
	closeErr := dir.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > 2048 {
		return false
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "application-grace.schedule") {
			return false
		}
	}
	return true
}
