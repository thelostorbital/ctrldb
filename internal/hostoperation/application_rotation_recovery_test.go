// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

type applicationRecoveryFixture struct {
	desired      host.PBMStorageConfiguration
	id           hostmongo.Identity
	input        PITRVerificationInput
	fault        string
	calls        []string
	storageReads int
	checks       int
	cancel       context.CancelFunc
}

func newApplicationRecoveryFixture(t *testing.T) *applicationRecoveryFixture {
	t.Helper()
	desired := automationRecordsDesired(t)
	now := time.Now().UTC()
	stamp := uint32(now.Unix())
	original := hostmongo.BackupSnapshot{MetadataID: strings.Repeat("a", 24), MetadataSHA256: strings.Repeat("b", 64), Name: "2026-01-01T00:00:00Z", OperationID: strings.Repeat("c", 24), ConfigurationSHA256: desired.SHA256(), Size: 100, FirstWrite: hostmongo.Timestamp{Seconds: stamp - 90}, LastWrite: hostmongo.Timestamp{Seconds: stamp - 80}, StartedAt: now.Add(-90 * time.Second), CompletedAt: now.Add(-80 * time.Second), ObservedAt: now.Add(-time.Minute)}
	start, end := hostmongo.Timestamp{Seconds: stamp - 81}, hostmongo.Timestamp{Seconds: stamp - 79}
	first, last := time.Unix(int64(start.Seconds), 0).UTC(), time.Unix(int64(end.Seconds), 0).UTC()
	file := fmt.Sprintf("pbmPitr/rs0/%s/%s-0.%s-0.oplog.s2", first.Format("20060102"), first.Format("20060102150405"), last.Format("20060102150405"))
	window := hostmongo.PITRWindow{Backup: original, ReplicaSet: "rs0", Chunks: 3, Bytes: 20, End: hostmongo.Timestamp{Seconds: stamp - 10}, IndexSHA256: strings.Repeat("d", 64), ClusterTime: hostmongo.Timestamp{Seconds: stamp}}
	bridge := hostmongo.PITRBridge{Backup: original, Found: true, MetadataID: strings.Repeat("e", 24), MetadataSHA256: strings.Repeat("f", 64), File: file, Start: start, End: end, Size: 5}
	return &applicationRecoveryFixture{desired: desired, id: hostmongo.Identity{ReplicaSet: "rs0", MemberDNS: "db.example.internal"}, input: PITRVerificationInput{original, bridge, window}}
}

func (r *applicationRecoveryFixture) Recheck(context.Context) error {
	r.calls = append(r.calls, "recheck")
	r.checks++
	if r.fault == "custody" && r.checks == 2 {
		return errors.New("changed")
	}
	return nil
}
func (r *applicationRecoveryFixture) ObservePBMStorage(context.Context) (hostmongo.PBMStorageSnapshot, error) {
	r.calls = append(r.calls, "storage")
	r.storageReads++
	s := hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("a", 24), DocumentSHA256: strings.Repeat("b", 64), ConfigurationSHA256: r.desired.SHA256(), ManifestSHA256: r.desired.ManifestRevision(), Epoch: hostmongo.Timestamp{Seconds: 1}, ClusterTime: hostmongo.Timestamp{Seconds: uint32(time.Now().Unix())}, ObservedAt: time.Now().UTC()}
	if r.fault == "storage-error" {
		return hostmongo.PBMStorageSnapshot{}, errors.New("private error")
	}
	if r.fault == "epoch" && r.storageReads == 3 {
		s.Epoch.Seconds++
	}
	if r.fault == "uncovered-epoch" {
		s.Epoch.Seconds = r.input.Window.End.Seconds + 1
	}
	if r.fault == "configuration" && r.storageReads == 3 {
		s.DocumentSHA256 = strings.Repeat("c", 64)
	}
	if r.fault == "clock-backward" && r.storageReads == 3 {
		s.ClusterTime.Seconds--
	}
	if r.fault == "old-last" && r.storageReads == 3 {
		s.ObservedAt = s.ObservedAt.Add(-time.Minute)
	}
	return s, nil
}
func (r *applicationRecoveryFixture) Primary(context.Context) (hostmongo.PrimarySnapshot, error) {
	r.calls = append(r.calls, "primary")
	s := hostmongo.PrimarySnapshot{ReplicaSet: r.id.ReplicaSet, Node: r.id.MemberDNS + ":27017", ObservedAt: time.Now().UTC()}
	if r.fault == "primary-error" {
		return hostmongo.PrimarySnapshot{}, errors.New("private error")
	}
	if r.fault == "old-primary" {
		s.ObservedAt = s.ObservedAt.Add(-time.Minute)
	}
	return s, nil
}
func (r *applicationRecoveryFixture) Agent(context.Context) (hostmongo.Snapshot, error) {
	r.calls = append(r.calls, "agent")
	s := hostmongo.Snapshot{ReplicaSet: r.id.ReplicaSet, Node: r.id.MemberDNS + ":27017", ObservedAt: time.Now().UTC(), StorageHealthy: r.fault != "storage-unreachable"}
	if r.fault == "agent-error" {
		return hostmongo.Snapshot{}, errors.New("private error")
	}
	return s, nil
}
func (r *applicationRecoveryFixture) WindowEnd(_ context.Context, b hostmongo.BackupIdentity) (hostmongo.PITRWindowEnd, error) {
	r.calls = append(r.calls, "window")
	if b.Name != r.input.Completed.Name || b.OperationID != r.input.Completed.OperationID {
		return hostmongo.PITRWindowEnd{}, errors.New("foreign backup")
	}
	w := r.input.Window
	w.ObservedAt = time.Now().UTC()
	w.Backup.ObservedAt = w.ObservedAt
	if r.fault == "window-error" {
		return hostmongo.PITRWindowEnd{}, errors.New("private error")
	}
	if r.fault == "foreign-backup" {
		w.Backup.MetadataSHA256 = strings.Repeat("0", 64)
	}
	if r.fault == "no-chunks" {
		w.Chunks = 0
	}
	if r.fault == "foreign-replica" {
		w.ReplicaSet = "other"
	}
	if r.fault == "old-window" {
		w.ObservedAt = w.ObservedAt.Add(-time.Minute)
		w.Backup.ObservedAt = w.ObservedAt
	}
	if r.fault == "cancel-window" {
		r.cancel()
	}
	start, end := w.End, w.End
	start.Seconds--
	first, last := time.Unix(int64(start.Seconds), 0).UTC(), time.Unix(int64(end.Seconds), 0).UTC()
	file := fmt.Sprintf("pbmPitr/%s/%s/%s-%d.%s-%d.oplog.s2", w.ReplicaSet, first.Format("20060102"), first.Format("20060102150405"), start.Increment, last.Format("20060102150405"), end.Increment)
	chunk := hostmongo.PITRWindowChunk{MetadataID: strings.Repeat("7", 24), MetadataSHA256: strings.Repeat("8", 64), File: file, Start: start, End: end, Size: 5}
	return hostmongo.PITRWindowEnd{Window: w, Chunk: chunk}, nil
}
func (r *applicationRecoveryFixture) Bridge(_ context.Context, b hostmongo.BackupIdentity) (hostmongo.PITRBridge, error) {
	r.calls = append(r.calls, "bridge")
	if b.Name != r.input.Completed.Name || b.OperationID != r.input.Completed.OperationID {
		return hostmongo.PITRBridge{}, errors.New("foreign backup")
	}
	value := r.input.Bridge
	value.ObservedAt = time.Now().UTC()
	value.Backup.ObservedAt = value.ObservedAt
	if r.fault == "bridge-error" {
		return hostmongo.PITRBridge{}, errors.New("private error")
	}
	if r.fault == "missing-bridge" {
		value.Found = false
	}
	if r.fault == "foreign-object" {
		value.File = "foreign"
	}
	if r.fault == "oversized-bridge" {
		value.Size = r.input.Window.Bytes + 1
	}
	if r.fault == "old-bridge" {
		value.ObservedAt = value.ObservedAt.Add(-time.Minute)
		value.Backup.ObservedAt = value.ObservedAt
	}
	return value, nil
}

func TestApplicationRotationRecoveryReadsHealthyOriginalAndFailsClosed(t *testing.T) {
	for _, fault := range []string{"none", "custody", "storage-error", "epoch", "uncovered-epoch", "configuration", "clock-backward", "old-last", "primary-error", "old-primary", "agent-error", "storage-unreachable", "window-error", "foreign-backup", "no-chunks", "foreign-replica", "old-window", "cancel-window", "bridge-error", "missing-bridge", "foreign-object", "oversized-bridge", "old-bridge", "aging"} {
		t.Run(fault, func(t *testing.T) {
			r := newApplicationRecoveryFixture(t)
			r.fault = fault
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.cancel = cancel
			clockCalls := 0
			clock := func() time.Time {
				clockCalls++
				at := time.Now().UTC()
				if fault == "aging" && clockCalls > 1 {
					at = at.Add(31 * time.Second)
				}
				return at
			}
			result, err := readApplicationRotationRecovery(ctx, r.desired, r.id, r.input.Completed, 10*time.Minute, r, clock)
			if fault == "none" {
				if err != nil || result.RecoveryInput.Completed != r.input.Completed || !result.Health.PrimaryAvailable || !result.Health.PBMAgentAvailable || !result.Health.PBMStorageConfigured || result.AuthorizationSHA256 != "" || result.RequestSHA256 != "" || !time.Now().UTC().Before(result.ValidUntil) {
					t.Fatal("valid native metadata refused or granted authority", err)
				}
				want := []string{"recheck", "storage", "primary", "agent", "storage", "window", "bridge", "storage", "recheck"}
				if !reflect.DeepEqual(r.calls, want) {
					t.Fatal("unbracketed reads", r.calls)
				}
			} else if err != ErrApplicationRotationRequest || result != (ApplicationRotationRecoveryObservation{}) {
				t.Fatal("unsafe metadata accepted", fault, err)
			}
			if fault == "cancel-window" && r.calls[len(r.calls)-1] != "window" {
				t.Fatal("read continued after cancellation", r.calls)
			}
		})
	}
}

func TestApplicationRotationRecoveryRequiresRecentIndexedCoverage(t *testing.T) {
	r := newApplicationRecoveryFixture(t)
	now := time.Now().UTC()
	in := r.input
	in.Window.ObservedAt = now
	in.Window.Backup.ObservedAt = now
	in.Bridge.ObservedAt = now
	in.Bridge.Backup.ObservedAt = now
	if !validApplicationRecoveryInput(in, r.id.ReplicaSet, now.Add(-time.Second), time.Minute, now) {
		t.Fatal("fixture")
	}
	// A genuinely old completed backup and valid bridge can still have a
	// stalled contiguous window. Preserve their identities while advancing the
	// cluster/report time; the lag boundary must independently reject it.
	later := now.Add(10 * time.Minute)
	in.Window.ObservedAt = later
	in.Window.Backup.ObservedAt = later
	in.Window.ClusterTime.Seconds = uint32(later.Unix())
	in.Bridge.ObservedAt = later
	in.Bridge.Backup.ObservedAt = later
	if validApplicationRecoveryInput(in, r.id.ReplicaSet, later.Add(-time.Second), time.Minute, later) {
		t.Fatal("stalled window accepted")
	}
}

func TestApplicationRotationRecoveryPublicEntryRequiresRetainedCustody(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		s := &ApplicationRotationCustody{}
		result, err := s.ObserveRecovery(ctx)
		if err != ErrApplicationRotationRequest || result != (ApplicationRotationRecoveryObservation{}) || !s.failed || s.recovery != nil {
			t.Fatal("unretained session returned recovery evidence")
		}
	}
	var absent *ApplicationRotationCustody
	if result, err := absent.ObserveRecovery(context.Background()); err != ErrApplicationRotationRequest || result != (ApplicationRotationRecoveryObservation{}) {
		t.Fatal("nil session")
	}
}
