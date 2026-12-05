// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

// The original signed delegation must be stored with the exact native intent.
// A separate wrapper preserves the lock-now journal's existing wire contract.
// This record is historical evidence, not current custody or permission to retry.
type applicationGraceScheduleRecord struct {
	Schema             string                         `json:"schema"`
	Retirement         rotationRetirementIntentRecord `json:"retirement"`
	DelegationEnvelope json.RawMessage                `json:"delegationEnvelope"`
}

type applicationGraceSchedule struct {
	scope          applicationGraceHistoryScope
	request        ParsedApplicationRotationRequest
	desired        hostmongo.ApplicationRotationRetirement
	intent         hostmongo.ApplicationRotationRetirementIntent
	digest         string
	recordedAt     time.Time
	scheduleBefore time.Time
}

// Verify the old request at the time it was actually admitted, never at the
// future worker's time and never by extending its expiry. The independently
// signed delegation permits just the deadline derived from that exact intent.
// Original access history, storage and authorization must come from current
// native enrollment. This pure read does not establish that scheduling succeeded,
// that a worker is installed, that scope is still live, or that a retry is safe.
func verifyApplicationGraceSchedule(root *os.Root, pin string, raw []byte, authorization string, history applicationAccessHistory, storage host.PBMStorageConfiguration, now time.Time) (applicationGraceSchedule, error) {
	fail := func() (applicationGraceSchedule, error) {
		return applicationGraceSchedule{}, ErrApplicationRotationRequest
	}
	var record applicationGraceScheduleRecord
	if root == nil || len(raw) == 0 || len(raw) > 512<<10 || now.IsZero() || now.Location() != time.UTC || !decodeAutomationRecord(raw, &record) || record.Schema != "HostApplicationGraceScheduleV1" {
		return fail()
	}
	r := record.Retirement
	if r.Schema != "HostApplicationRotationRetirementIntentV1" || r.RecordedAt.IsZero() || r.RecordedAt.Location() != time.UTC || r.RecordedAt.After(now) || !validBootNumber(r.OwnerGeneration) || !hashPattern.MatchString(r.OwnerSHA256) || strings.Trim(r.OwnerSHA256, "0") == "" || r.AuthorizationSHA256 != authorization {
		return fail()
	}
	request, err := VerifyApplicationRotationEnvelope(root, pin, r.RequestEnvelope, r.RecordedAt)
	if err != nil || request.request.Review.Observation.AuthorizationSHA256 != authorization {
		return fail()
	}
	evidence, err := verifyApplicationRotationRetirementEvidenceEnvelope(root, pin, r.EvidenceEnvelope)
	if err != nil || !evidence.matches(request, r.Recovery, storage, history, r.Handover, r.RecordedAt) {
		return fail()
	}
	grant, err := verifyApplicationGraceDelegation(root, pin, record.DelegationEnvelope)
	if err != nil {
		return fail()
	}
	expected, err := DraftApplicationGraceDelegation(request, r.Handover, evidence.value, grant.value.IssuedAt)
	if err != nil || expected != grant.value || r.RecordedAt.Before(grant.value.IssuedAt) || !r.RecordedAt.Before(grant.value.ScheduleBefore) {
		return fail()
	}
	targets, err := rotationRetirementTargets(history, request, r.Handover)
	if err != nil || !sameGraceScheduleTargets(targets, r.Desired) || !graceSchedulingIntentMatches(request, grant.value, r.Desired, r.Intent, r.RecordedAt) {
		return fail()
	}
	scope := applicationGraceHistoryScope{authorization, grant.digest, maintenanceDigest(raw), grant.value.OldUserID, r.Intent.ReplicaSet, r.Intent.MemberDNS, grant.value.OldUser}
	if !scope.valid() {
		return fail()
	}
	return applicationGraceSchedule{scope, request, r.Desired, r.Intent, maintenanceDigest(raw), r.RecordedAt, grant.value.ScheduleBefore}, nil
}

// Observations may have been refreshed between handover and intent; every
// identity, role, database, policy and document digest must still match.
func sameGraceScheduleTargets(expected, actual hostmongo.ApplicationRotationRetirement) bool {
	if actual.OldBefore.ObservedAt.Location() != time.UTC || actual.NewBefore.ObservedAt.Location() != time.UTC || actual.OldBefore.ObservedAt.Before(expected.OldBefore.ObservedAt) || actual.NewBefore.ObservedAt.Before(expected.NewBefore.ObservedAt) {
		return false
	}
	expected.OldBefore.ObservedAt = actual.OldBefore.ObservedAt
	expected.NewBefore.ObservedAt = actual.NewBefore.ObservedAt
	a, errA := json.Marshal(expected)
	b, errB := json.Marshal(actual)
	return errA == nil && errB == nil && string(a) == string(b)
}

func graceSchedulingIntentMatches(request ParsedApplicationRotationRequest, grant ApplicationGraceDelegation, desired hostmongo.ApplicationRotationRetirement, i hostmongo.ApplicationRotationRetirementIntent, recorded time.Time) bool {
	raw, err := json.Marshal(desired)
	review := request.request.Review
	original := review.Observation
	if len(original.Pairs) == 0 {
		return false
	}
	b := i.AdministrativeBoundary
	if err != nil || i.OperationID != review.OperationID || desired.OperationID != i.OperationID || i.ConfigurationSHA256 != maintenanceDigest(raw) || desired.Mode != "after-grace" || desired.GraceHours != 24 || i.Mode != desired.Mode || i.ReplicaSet != original.Pairs[0].ConnectionsA.ReplicaSet || i.MemberDNS != original.Pairs[0].ConnectionsA.Node ||
		i.StartedAt.IsZero() || i.StartedAt.Location() != time.UTC || i.StartedAt.Before(grant.IssuedAt) || !i.StartedAt.Before(grant.ScheduleBefore) || i.StartedAt.After(recorded) || i.LockAfter.Location() != time.UTC || !i.LockAfter.Equal(i.StartedAt.Truncate(time.Millisecond).Add(24*time.Hour)) ||
		!rotationSameUser(i.Old, desired.OldBefore) || !rotationSameUser(i.New, desired.NewBefore) || i.Old.UserID != grant.OldUserID || i.New.UserID != grant.NewUserID || i.Old.User != grant.OldUser || i.New.User != grant.NewUser ||
		b.Schema != "HostApplicationAdministrativeBoundaryV1" || b.OperationID != grant.ProvisioningOperationID || b.ReplicaSet != i.ReplicaSet || b.Node != i.MemberDNS || !hashPattern.MatchString(b.InventorySHA256) || strings.Trim(b.InventorySHA256, "0") == "" || b.ObservedAt.Location() != time.UTC || b.ValidUntil.Location() != time.UTC || b.ObservedAt.Before(grant.IssuedAt) || b.ObservedAt.After(i.StartedAt) || !recorded.Before(b.ValidUntil) || b.ValidUntil.After(b.ObservedAt.Add(30*time.Second)) {
		return false
	}
	for index, u := range []hostmongo.ApplicationUserState{i.Old, i.New} {
		before := desired.OldBefore
		c := i.OldConnections
		if index == 1 {
			before = desired.NewBefore
			c = i.NewConnections
		}
		if u.ObservedAt.Location() != time.UTC || u.ObservedAt.Before(before.ObservedAt) || u.ObservedAt.After(i.StartedAt) || c.ReplicaSet != i.ReplicaSet || c.Node != i.MemberDNS || c.User != u.User || c.AuthDB != "admin" || c.Active < 0 || c.Active > 10000 || c.Idle < 0 || c.Idle > 10000 || c.Active+c.Idle > 10000 || c.StartedAt.Location() != time.UTC || c.ObservedAt.Location() != time.UTC || c.StartedAt.Before(grant.IssuedAt) || c.ObservedAt.Before(c.StartedAt) || c.ObservedAt.After(i.StartedAt) {
			return false
		}
		if index == 0 && (c.Active != 0 || c.Idle != 0) || index == 1 && c.Active == 0 && c.Idle == 0 && !desired.AllowIdle {
			return false
		}
	}
	return true
}

var graceScheduleNames = [...]string{"application-grace.schedule-intent.json", "application-grace.schedule-result.json"}

type applicationGraceScheduledRecord struct {
	Schema       string                               `json:"schema"`
	IntentSHA256 string                               `json:"intentSHA256"`
	Scheduled    hostmongo.ApplicationRotationRetired `json:"scheduled"`
	RecordedAt   time.Time                            `json:"recordedAt"`
}

type applicationGraceScheduledHistory struct {
	schedule applicationGraceSchedule
	result   applicationGraceScheduledRecord
	files    [2]*enrollmentFileRecord
}

// Both receipts are required. A lone intent is an ambiguous scheduling attempt,
// never a reason to recreate metadata or retry. This loader provides read evidence
// only; the worker must separately observe current metadata and a never-consumed
// terminal state under native exclusion before it can consider locking anything.
func loadApplicationGraceScheduledHistory(root *os.Root, pin, authorization string, history applicationAccessHistory, storage host.PBMStorageConfiguration, now time.Time) (*applicationGraceScheduledHistory, error) {
	fail := func() (*applicationGraceScheduledHistory, error) { return nil, ErrApplicationRotationRequest }
	if root == nil {
		return fail()
	}
	h := &applicationGraceScheduledHistory{}
	for index, name := range graceScheduleNames {
		before, err := root.Lstat(name)
		if err != nil {
			return fail()
		}
		raw, err := readEnrollmentFile(root, name, 512<<10)
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) {
			return fail()
		}
		h.files[index] = &enrollmentFileRecord{data: raw, identity: after}
	}
	var err error
	h.schedule, err = verifyApplicationGraceSchedule(root, pin, h.files[0].data, authorization, history, storage, now)
	if err != nil || !decodeAutomationRecord(h.files[1].data, &h.result) || !graceScheduledResultMatches(h.schedule, h.result, now) || h.check(root) != nil {
		return fail()
	}
	return h, nil
}

func graceScheduledResultMatches(s applicationGraceSchedule, r applicationGraceScheduledRecord, now time.Time) bool {
	i, d, old := s.intent, s.desired, r.Scheduled.Old
	return r.Scheduled.PostWriteMatches(hostmongo.Identity{ReplicaSet: i.ReplicaSet, MemberDNS: i.MemberDNS}, d.AllowIdle, r.RecordedAt) && s.digest != "" && r.Schema == "HostApplicationGraceScheduledV2" && r.IntentSHA256 == s.digest && r.Scheduled.Intent == i && r.RecordedAt.Location() == time.UTC && !r.RecordedAt.Before(s.recordedAt) && r.RecordedAt.Before(s.scheduleBefore) && !r.RecordedAt.After(now) && s.request.fresh(r.RecordedAt) &&
		old.User == d.Old.Name && old.AuthDB == "admin" && old.UserID == i.Old.UserID && old.OperationID == d.Old.OperationID && old.State == "active" && hashPattern.MatchString(old.DocumentSHA256) && strings.Trim(old.DocumentSHA256, "0") != "" && old.DocumentSHA256 != i.Old.DocumentSHA256 && old.ObservedAt.Location() == time.UTC && !old.ObservedAt.Before(s.recordedAt) && !old.ObservedAt.After(r.RecordedAt) &&
		rotationSameUser(r.Scheduled.New, i.New) && r.Scheduled.New.ObservedAt.Location() == time.UTC && !r.Scheduled.New.ObservedAt.Before(old.ObservedAt) && !r.Scheduled.New.ObservedAt.After(r.RecordedAt)
}

func (h *applicationGraceScheduledHistory) check(root *os.Root) error {
	if h == nil || root == nil {
		return ErrApplicationRotationRequest
	}
	dir, err := root.Open(".")
	if err != nil {
		return ErrApplicationRotationRequest
	}
	entries, readErr := dir.ReadDir(2049)
	closeErr := dir.Close()
	if readErr != nil && readErr != io.EOF || closeErr != nil || len(entries) > 2048 {
		return ErrApplicationRotationRequest
	}
	count := 0
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "application-grace.schedule") {
			continue
		}
		if entry.Name() != graceScheduleNames[0] && entry.Name() != graceScheduleNames[1] {
			return ErrApplicationRotationRequest
		}
		count++
	}
	if count != 2 {
		return ErrApplicationRotationRequest
	}
	for index, name := range graceScheduleNames {
		file := h.files[index]
		if file == nil {
			return ErrApplicationRotationRequest
		}
		before, err := root.Lstat(name)
		if err != nil || !os.SameFile(before, file.identity) {
			return ErrApplicationRotationRequest
		}
		raw, err := readEnrollmentFile(root, name, 512<<10)
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) || string(raw) != string(file.data) {
			return ErrApplicationRotationRequest
		}
	}
	return nil
}
