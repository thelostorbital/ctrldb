// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// PBMStorageCreationProgress contains only public identities and observations.
// An acknowledged insert is not a verified configuration. On error, progress is
// investigation evidence only; it cannot authorize retry, adoption or release.
type PBMStorageCreationProgress struct {
	CompletedStep        string                `json:"completedStep"`
	Intent               PBMStorageWriteIntent `json:"intent"`
	InsertDispatched     bool                  `json:"insertDispatched"`
	InsertAcknowledged   bool                  `json:"insertAcknowledged"`
	InsertDispatchedAt   time.Time             `json:"insertDispatchedAt"`
	InsertAcknowledgedAt time.Time             `json:"insertAcknowledgedAt"`
	Observed             PBMStorageSnapshot    `json:"observed"`
}

// PBMStorageCreation retains one database connection and one prospective insert
// across separately authorized steps. Do not copy it. Every failed invocation,
// including a repeated or out-of-order step, permanently stops this handle.
// It never reconnects or resumes a lost original operation.
type PBMStorageCreation struct {
	mu        sync.Mutex
	id        Identity
	desired   host.PBMStorageConfiguration
	authority PBMStorageAuthority
	command   func(context.Context, bson.D) (bson.Raw, error)
	close     func() error
	raw       bson.Raw
	progress  PBMStorageCreationProgress
	next      int
	stopped   bool
	closed    bool
	closeErr  error
}

// PBMStorageCreationSteps is the fixed database order. Admission before this
// sequence and the final host seal remain the caller's separate obligations.
func PBMStorageCreationSteps() []string {
	return []string{"prepare", "insert", "readback", "verify", "record"}
}

// BeginPBMStorageCreation opens only the retained database client. Advance must
// still obtain the original authority's durable intent and current pre-insert
// authorization before its one insert. The caller must keep the continuous host
// claim and supply fresh step authority through that same authority object.
func BeginPBMStorageCreation(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, authority PBMStorageAuthority) (*PBMStorageCreation, error) {
	if ctx == nil || ctx.Err() != nil || authority == nil {
		return nil, storageFailure("database-input")
	}
	if _, err := expectedPBMStorage(desired); err != nil {
		return nil, storageFailure("database-input")
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return nil, storageFailure("database-input")
	}
	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, storageFailure("database-connect")
	}
	return &PBMStorageCreation{id: id, desired: desired, authority: authority,
		command: func(ctx context.Context, command bson.D) (bson.Raw, error) {
			return pbmCommand(ctx, client.Database("admin"), command)
		},
		close: func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return client.Disconnect(ctx)
		},
	}, nil
}

// pbmStorageStepCeiling bounds one database step when the caller's signed
// authorization would allow longer. Thirty seconds did not fit live: every host
// custody check before and after the readback consumed the window (attempt 110,
// 10 Dec 2026, readback refused at the step deadline).
const pbmStorageStepCeiling = 90 * time.Second

// Advance consumes exactly one expected step. Each step has a fixed
// ceiling, further bounded by the caller's current signed authorization. The
// timeout is not extended while a step is running. New contexts cannot revive a
// failed handle. All original authority callbacks remain in their original order.
func (s *PBMStorageCreation) Advance(ctx context.Context, step string) (progress PBMStorageCreationProgress, err error) {
	if s == nil {
		return progress, storageFailure("database-input")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.closed {
		return s.progress, storageFailure("database-input")
	}
	s.stopped = true
	defer func() { progress = s.progress }()
	steps := PBMStorageCreationSteps()
	if ctx == nil || ctx.Err() != nil || s.authority == nil || s.command == nil || s.next >= len(steps) || step != steps[s.next] {
		return progress, storageFailure("database-input")
	}
	ctx, cancel := context.WithTimeout(ctx, pbmStorageStepCeiling)
	defer cancel()
	switch step {
	case "prepare":
		err = s.prepare(ctx)
	case "insert":
		err = s.insert(ctx)
	case "readback":
		if s.authority.RevalidatePBMStorageInsert(ctx, s.progress.Intent) != nil || ctx.Err() != nil {
			err = storageFailure("database-revalidate-after")
		} else {
			s.progress.Observed, err = s.readback(ctx)
		}
	case "verify":
		if s.authority.RevalidatePBMStorageInsert(ctx, s.progress.Intent) != nil || ctx.Err() != nil {
			err = storageFailure("database-record")
		}
	case "record":
		// Read again under this step's window. Do not relabel an earlier
		// observation with a new timestamp or a refreshed permit.
		var observed PBMStorageSnapshot
		observed, err = s.readback(ctx)
		if err == nil {
			s.progress.Observed = observed
			if s.authority.RecordPBMStorageInsert(ctx, s.progress.Intent, observed) != nil || ctx.Err() != nil {
				err = storageFailure("database-record")
			}
		}
	}
	if err != nil || ctx.Err() != nil {
		if err == nil {
			err = storageFailure("database-operation")
		}
		return progress, err
	}
	s.progress.CompletedStep = step
	s.next++
	s.stopped = false
	return progress, nil
}

func (s *PBMStorageCreation) prepare(ctx context.Context) error {
	hello, err := s.command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, s.id) != nil {
		return storageFailure("database-hello")
	}
	epoch, err := clusterClock(hello, walltime.Now())
	if err != nil {
		return storageFailure("database-clock")
	}
	body, err := expectedPBMStorage(s.desired)
	if err != nil {
		return storageFailure("database-document")
	}
	oid := bson.NewObjectID()
	doc := bson.D{{Key: "_id", Value: oid}}
	for _, name := range []string{"storage", "pitr", "backup"} {
		doc = append(doc, bson.E{Key: name, Value: body.Lookup(name).Document()})
	}
	doc = append(doc, bson.E{Key: "epoch", Value: bson.Timestamp{T: epoch.Seconds, I: epoch.Increment}})
	raw, err := bson.Marshal(doc)
	if err != nil {
		return storageFailure("database-document")
	}
	hash := sha256.Sum256(raw)
	s.raw = raw
	s.progress.Intent = PBMStorageWriteIntent{oid.Hex(), hex.EncodeToString(hash[:]), s.desired.SHA256(), s.desired.ManifestRevision(), epoch}
	if s.authority.BeforePBMStorageInsert(ctx, s.progress.Intent) != nil || ctx.Err() != nil {
		return storageFailure("database-admission")
	}
	return nil
}

func (s *PBMStorageCreation) insert(ctx context.Context) error {
	indexes, err := s.command(ctx, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return storageFailure("database-indexes-before")
	}
	found, err := s.command(ctx, pbmStorageFindCommand())
	if err != nil || !emptyPBMStorage(found) {
		return storageFailure("database-empty")
	}
	if s.authority.RevalidatePBMStorageInsert(ctx, s.progress.Intent) != nil || ctx.Err() != nil {
		return storageFailure("database-revalidate-before")
	}
	s.progress.InsertDispatched, s.progress.InsertDispatchedAt = true, walltime.Now()
	inserted, err := s.command(ctx, pbmStorageInsertCommand(s.raw))
	// Retain an unambiguous acknowledgement even if its arrival is too late
	// to complete the step. It never resets the consumed insertion attempt.
	if err == nil && acknowledgedPBMInsert(inserted) {
		s.progress.InsertAcknowledged, s.progress.InsertAcknowledgedAt = true, walltime.Now()
	}
	if err != nil || !s.progress.InsertAcknowledged || ctx.Err() != nil {
		return storageFailure("database-insert")
	}
	return nil
}

func (s *PBMStorageCreation) readback(ctx context.Context) (PBMStorageSnapshot, error) {
	indexes, err := s.command(ctx, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return PBMStorageSnapshot{}, storageFailure("database-indexes-after")
	}
	found, err := s.command(ctx, pbmStorageFindCommand())
	if err != nil {
		return PBMStorageSnapshot{}, storageFailure("database-readback")
	}
	hello, err := s.command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil {
		return PBMStorageSnapshot{}, storageFailure("database-clock-after")
	}
	snapshot, err := parsePBMStorage(found, hello, s.id, s.desired, walltime.Now())
	intent := s.progress.Intent
	if err != nil || snapshot.ConfigID != intent.ConfigID || snapshot.DocumentSHA256 != intent.DocumentSHA256 || snapshot.Epoch != intent.Epoch || ctx.Err() != nil {
		return PBMStorageSnapshot{}, storageFailure("database-verify")
	}
	return snapshot, nil
}

// Close releases the database client, not the host claim or configuration. It
// never performs rollback, deletion or another insert. A closed handle cannot
// be advanced, and partial progress remains available to its existing caller.
func (s *PBMStorageCreation) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed, s.stopped = true, true
	clear(s.raw)
	s.raw = nil
	if s.close != nil && s.close() != nil {
		s.closeErr = storageFailure("database-disconnect")
	}
	return s.closeErr
}
