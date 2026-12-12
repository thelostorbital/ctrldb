// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
)

type storageStepsFixture struct {
	session   *PBMStorageCreation
	journal   *storageWriteJournal
	fault     string
	stored    bson.D
	commands  []string
	inserts   int
	closes    int
	beforeAck func()
}

// Provider fixtures exercise the actual state machine, BSON validation and
// authority calls. They are not evidence of native MongoDB or host custody.
func newStorageStepsFixture(t *testing.T) *storageStepsFixture {
	t.Helper()
	desired, _ := storageFixture(t)
	_, hello, id, _ := heartbeatFixture()
	primary, profile := storageIndexFixture()
	f := &storageStepsFixture{journal: &storageWriteJournal{}}
	f.session = &PBMStorageCreation{id: id, desired: desired, authority: f.journal,
		close: func() error { f.closes++; return nil },
		command: func(ctx context.Context, cmd bson.D) (bson.Raw, error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			f.commands = append(f.commands, cmd[0].Key)
			switch cmd[0].Key {
			case "hello":
				now := time.Now().UTC()
				fresh := setField(hello, "localTime", now)
				fresh = setField(fresh, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: uint32(now.Unix()), I: 2}}})
				return rawBSON(t, fresh), nil
			case "listIndexes":
				if f.fault == "indexes" {
					return rawBSON(t, storageReply(primary)), nil
				}
				return rawBSON(t, storageReply(primary, profile)), nil
			case "find":
				if f.stored == nil {
					return rawBSON(t, storageReply()), nil
				}
				stored := f.stored
				if f.fault == "readback" {
					stored = setField(stored, "_id", bson.NewObjectID())
				}
				return rawBSON(t, storageReply(stored)), nil
			case "insert":
				f.inserts++
				if f.journal.intent.ConfigID == "" || f.journal.checks != 1 {
					t.Fatal("insert without durable intent and immediate authority")
				}
				wire := rawBSON(t, cmd)
				concern := wire.Lookup("writeConcern").Document()
				if !textIs(concern.Lookup("w"), "majority") || !integer(concern.Lookup("wtimeout"), 5000) || !boolean(wire.Lookup("ordered"), true) {
					t.Fatal("insert safety options changed")
				}
				documents, err := wire.Lookup("documents").Array().Values()
				if err != nil || len(documents) != 1 || bson.Unmarshal(documents[0].Document(), &f.stored) != nil {
					t.Fatal("insert document unavailable")
				}
				if f.fault == "lost-reply" {
					return nil, errors.New("untrusted provider failure text")
				}
				if f.beforeAck != nil {
					f.beforeAck()
				}
				reply := bson.D{{Key: "ok", Value: 1}, {Key: "n", Value: int32(1)}}
				if f.fault == "write-concern" {
					reply = append(reply, bson.E{Key: "writeConcernError", Value: bson.D{{Key: "code", Value: 64}}})
				}
				return rawBSON(t, reply), nil
			}
			t.Fatal("unexpected database command", cmd[0].Key)
			return nil, errors.New("unexpected command")
		},
	}
	t.Cleanup(func() { _ = f.session.Close() })
	return f
}

func TestPBMStorageStepsKeepOriginalInsertAcrossFreshWindows(t *testing.T) {
	f := newStorageStepsFixture(t)
	var previous PBMStorageCreationProgress
	for _, step := range PBMStorageCreationSteps() {
		ctx, cancel := context.WithCancel(context.Background())
		progress, err := f.session.Advance(ctx, step)
		cancel() // Expiring a completed window must not poison the next one.
		if err != nil || progress.CompletedStep != step || progress.Intent != f.journal.intent {
			t.Fatal("step did not retain its original intent", step, err)
		}
		if previous.Intent.ConfigID != "" && progress.Intent != previous.Intent {
			t.Fatal("fresh window replaced insertion identity")
		}
		if step == "record" && !progress.Observed.ObservedAt.After(previous.Observed.ObservedAt) {
			t.Fatal("record stage reused a historical readback timestamp")
		}
		previous = progress
	}
	if f.inserts != 1 || f.journal.checks != 3 || f.journal.records != 1 || !previous.InsertAcknowledged || previous.Observed.DocumentSHA256 != previous.Intent.DocumentSHA256 || previous.InsertAcknowledgedAt.Before(previous.InsertDispatchedAt) {
		t.Fatal("original acknowledged insert not verified exactly once")
	}
	before := len(f.commands)
	if _, err := f.session.Advance(context.Background(), "insert"); err == nil || len(f.commands) != before || f.inserts != 1 {
		t.Fatal("completed sequence admitted another insert")
	}
	if err := f.session.Close(); err != nil || f.session.Close() != nil || f.closes != 1 {
		t.Fatal("client was not closed exactly once")
	}
}

func TestPBMStorageStepsRejectFaultsWithoutReplay(t *testing.T) {
	for _, fault := range []string{"before", "revalidate", "indexes", "existing", "lost-reply", "write-concern", "after", "readback", "record", "cancel-before-insert", "cancel-after-ack", "drift-before-record"} {
		t.Run(fault, func(t *testing.T) {
			f := newStorageStepsFixture(t)
			f.fault = fault
			f.journal.fault = fault
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var failed PBMStorageCreationProgress
			var failure error
			for _, step := range PBMStorageCreationSteps() {
				if step == "insert" {
					if fault == "cancel-before-insert" {
						cancel()
					}
					if fault == "cancel-after-ack" {
						f.beforeAck = cancel
					}
					if fault == "existing" {
						_, f.stored = storageFixture(t)
					}
				}
				if fault == "drift-before-record" && step == "record" {
					f.fault = "readback"
				}
				failed, failure = f.session.Advance(ctx, step)
				if failure != nil {
					break
				}
			}
			if !errors.Is(failure, errStorageObservation) || failure.Error() != errStorageObservation.Error() {
				t.Fatal("fault admitted or provider output exposed", failure)
			}
			if (fault == "before" || fault == "revalidate" || fault == "indexes" || fault == "existing" || fault == "cancel-before-insert") && f.inserts != 0 {
				t.Fatal("refusal dispatched an insert")
			}
			if fault == "cancel-after-ack" && (!failed.InsertDispatched || !failed.InsertAcknowledged || failed.InsertAcknowledgedAt.IsZero() || failed.CompletedStep != "prepare") {
				t.Fatal("late acknowledgement lost or promoted to completed insertion")
			}
			if fault == "lost-reply" && (!failed.InsertDispatched || failed.InsertAcknowledged || failed.CompletedStep != "prepare") {
				t.Fatal("uncertain response treated as acknowledgement")
			}
			before, inserts := len(f.commands), f.inserts
			for _, step := range PBMStorageCreationSteps() {
				if _, err := f.session.Advance(context.Background(), step); err == nil {
					t.Fatal("fresh context revived failed sequence", step)
				}
			}
			if len(f.commands) != before || f.inserts != inserts || f.inserts > 1 {
				t.Fatal("stopped sequence issued another database operation")
			}
		})
	}
}

func TestPBMStorageStepsRequireOrderAndStopOnRepeatedCommands(t *testing.T) {
	for _, fault := range []string{"skip", "repeat", "unknown", "nil-context", "closed", "zero-state"} {
		t.Run(fault, func(t *testing.T) {
			f := newStorageStepsFixture(t)
			step, ctx := "prepare", context.Background()
			switch fault {
			case "skip":
				step = "insert"
			case "repeat":
				if _, err := f.session.Advance(ctx, step); err != nil {
					t.Fatal(err)
				}
			case "unknown":
				step = "replace"
			case "nil-context":
				ctx = nil
			case "closed":
				if err := f.session.Close(); err != nil {
					t.Fatal(err)
				}
			case "zero-state":
				f.session = &PBMStorageCreation{}
			}
			before := len(f.commands)
			if _, err := f.session.Advance(ctx, step); err == nil {
				t.Fatal("invalid sequence accepted")
			}
			if _, err := f.session.Advance(context.Background(), "prepare"); err == nil || len(f.commands) != before || f.inserts != 0 {
				t.Fatal("invalid sequence revived")
			}
		})
	}
}

func TestPBMStorageStepsSerializeCompetingInsertions(t *testing.T) {
	f := newStorageStepsFixture(t)
	if _, err := f.session.Advance(context.Background(), "prepare"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.session.Advance(context.Background(), "insert")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 || f.inserts != 1 {
		t.Fatal("competing command repeated or lost insertion")
	}
	if _, err := f.session.Advance(context.Background(), "readback"); err == nil {
		t.Fatal("repeated command did not stop sequence")
	}
}

func TestBeginPBMStorageCreationRefusesMissingAuthorityBeforeConnection(t *testing.T) {
	if s, err := BeginPBMStorageCreation(context.Background(), Identity{}, nil, host.Secret{}, host.PBMStorageConfiguration{}, nil); err == nil || s != nil {
		t.Fatal("unguarded database client admitted")
	}
}

func TestPBMStorageStepsKeepCallerDeadlineAndBoundUnboundedContexts(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		f := newStorageStepsFixture(t)
		for _, step := range PBMStorageCreationSteps() {
			started := time.Now()
			ctx, until := context.Background(), started.Add(pbmStorageStepCeiling)
			cancel := func() {}
			if bounded {
				until = started.Add(5 * time.Second)
				ctx, cancel = context.WithDeadline(ctx, until)
			}
			command := f.session.command
			f.session.command = func(ctx context.Context, cmd bson.D) (bson.Raw, error) {
				deadline, ok := ctx.Deadline()
				if !ok || deadline.After(until.Add(10*time.Millisecond)) || (bounded && !deadline.Equal(until)) {
					t.Fatal("database command extended or lost current window")
				}
				return command(ctx, cmd)
			}
			_, err := f.session.Advance(ctx, step)
			cancel()
			f.session.command = command
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestPBMStorageStepsCloseAtEveryBoundaryWithoutRollbackOrResume(t *testing.T) {
	steps := PBMStorageCreationSteps()
	for count := 0; count <= len(steps); count++ {
		f := newStorageStepsFixture(t)
		for _, step := range steps[:count] {
			if _, err := f.session.Advance(context.Background(), step); err != nil {
				t.Fatal(err)
			}
		}
		commands, inserts := len(f.commands), f.inserts
		if err := f.session.Close(); err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := f.session.Advance(context.Background(), step); err == nil {
				t.Fatal("closed sequence resumed")
			}
		}
		if len(f.commands) != commands || f.inserts != inserts || f.closes != 1 || (inserts == 1 && f.stored == nil) {
			t.Fatal("close changed database state or admitted another command")
		}
	}
}

func TestPBMStorageStepsRetainDisconnectFailureWithoutRetry(t *testing.T) {
	f := newStorageStepsFixture(t)
	f.session.close = func() error {
		f.closes++
		return errors.New("untrusted disconnect failure")
	}
	for i := 0; i < 2; i++ {
		if err := f.session.Close(); PBMStorageFailureStage(err) != "database-disconnect" || err.Error() != errStorageObservation.Error() {
			t.Fatal("disconnect failure hidden or provider text exposed")
		}
	}
	if f.closes != 1 || len(f.commands) != 0 {
		t.Fatal("disconnect retried or database command issued")
	}
}
