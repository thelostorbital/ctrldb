// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

var errRestoreObservation = errors.New("PBM restore metadata unavailable or inconsistent")

// restoreStatuses are the PBM v2.15.0 defs.Status values a logical restore
// can report. "done" and "error" are terminal; anything else is running.
var restoreStatuses = []string{"starting", "running", "dumpDone", "done", "error", "canceled", "partlyDone"}

// RestoreProgress is a read-only report of one dispatched restore. Reason is
// PBM's failure text reduced to plain words by restoreReason: live attempt 148
// failed five seconds into a base restore and the receipt could not say why.
type RestoreProgress struct {
	Name       string    `json:"name"`
	CommandID  string    `json:"commandId"`
	Backup     string    `json:"backup"`
	Status     string    `json:"status"`
	PITR       int64     `json:"pitr"`
	Failed     bool      `json:"failed"`
	Reason     string    `json:"reason,omitempty"`
	StartedAt  time.Time `json:"startedAt,omitzero"`
	ChangedAt  time.Time `json:"changedAt,omitzero"`
	Terminal   bool      `json:"terminal"`
	ObservedAt time.Time `json:"observedAt"`
	// Found is false when PBM has not created metadata for the command yet.
	Found bool `json:"found"`
}

// ObservePBMRestore reads the restore metadata of one dispatched command.
func ObservePBMRestore(ctx context.Context, id Identity, ca []byte, password host.Secret, intent RestoreCommandIntent) (progress RestoreProgress, err error) {
	if ctx == nil || ctx.Err() != nil || intent.Kind != "restore" || VerifyRestoreCommandIntent(intent) != nil {
		return progress, errRestoreObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return progress, errRestoreObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return progress, errRestoreObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			progress, err = RestoreProgress{}, errRestoreObservation
		}
	}()
	return observePBMRestore(ctx, id, intent, func(ctx context.Context, c bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), c)
	}, func() time.Time { return walltime.Now() })
}

func restoreFindCommand(name string) bson.D {
	projection := bson.D{}
	for _, key := range strings.Fields("name opid backup status error pitr start_ts last_transition_ts type replsets.name replsets.status replsets.error") {
		projection = append(projection, bson.E{Key: key, Value: 1})
	}
	return bson.D{{Key: "find", Value: "pbmRestores"}, {Key: "filter", Value: bson.D{{Key: "name", Value: name}}}, {Key: "projection", Value: projection},
		{Key: "readConcern", Value: bson.D{{Key: "level", Value: "majority"}}}, {Key: "limit", Value: int64(2)}, {Key: "batchSize", Value: int32(2)}, {Key: "singleBatch", Value: true}}
}

func observePBMRestore(ctx context.Context, id Identity, intent RestoreCommandIntent, command func(context.Context, bson.D) (bson.Raw, error), clock func() time.Time) (RestoreProgress, error) {
	fail := func() (RestoreProgress, error) { return RestoreProgress{}, errRestoreObservation }
	if ctx == nil || ctx.Err() != nil || !id.valid() || command == nil || clock == nil || intent.Kind != "restore" || VerifyRestoreCommandIntent(intent) != nil {
		return fail()
	}
	hello, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil || verifyHello(hello, id) != nil {
		return fail()
	}
	raw, err := command(ctx, restoreFindCommand(intent.Name))
	if err != nil {
		return fail()
	}
	doc, err := document(raw, "ok cursor $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return fail()
	}
	cursor, err := subdocument(doc["cursor"], "id ns firstBatch")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmRestores") {
		return fail()
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return fail()
	}
	items, err := batch.Values()
	now := clock()
	if err != nil || len(items) > 1 || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	progress := RestoreProgress{Name: intent.Name, CommandID: intent.CommandID, ObservedAt: now}
	if len(items) == 0 {
		return progress, nil
	}
	meta, err := subdocument(items[0], "_id name opid backup status error pitr start_ts last_transition_ts type replsets")
	if err != nil || !textIs(meta["name"], intent.Name) || !textIs(meta["opid"], intent.CommandID) || !textIs(meta["type"], "logical") {
		return fail()
	}
	status, ok := meta["status"].StringValueOK()
	if !ok || !slices.Contains(restoreStatuses, status) {
		return fail()
	}
	// PBM records the backup name once it has resolved the snapshot; before
	// that the field is empty. A different name is never accepted.
	if backup, present := meta["backup"]; present {
		name, ok := backup.StringValueOK()
		if !ok || (name != "" && name != intent.BackupName) {
			return fail()
		}
		progress.Backup = name
	}
	if value, present := meta["pitr"]; present {
		pitr, ok := value.AsInt64OK()
		if !ok || pitr < 0 || (pitr != 0 && pitr != int64(intent.OplogSeconds)) {
			return fail()
		}
		progress.PITR = pitr
	}
	if value, present := meta["error"]; present {
		message, ok := value.StringValueOK()
		if !ok {
			return fail()
		}
		progress.Failed = message != ""
		progress.Reason = restoreReason(message)
	}
	for key, target := range map[string]*time.Time{"start_ts": &progress.StartedAt, "last_transition_ts": &progress.ChangedAt} {
		if value, present := meta[key]; present {
			seconds, ok := value.AsInt64OK()
			if !ok || seconds < 0 || seconds > now.Unix()+30 {
				return fail()
			}
			if seconds > 0 {
				*target = time.Unix(seconds, 0).UTC()
			}
		}
	}
	if sets, present := meta["replsets"]; present {
		array, ok := sets.ArrayOK()
		if !ok {
			return fail()
		}
		members, err := array.Values()
		if err != nil || len(members) > 1 {
			return fail()
		}
		for _, m := range members {
			member, err := subdocument(m, "name status error")
			if err != nil || !textIs(member["name"], id.ReplicaSet) {
				return fail()
			}
			if value, present := member["error"]; present {
				message, ok := value.StringValueOK()
				if !ok {
					return fail()
				}
				if progress.Reason == "" {
					progress.Reason = restoreReason(message)
				}
				progress.Failed = progress.Failed || message != ""
			}
		}
	}
	progress.Status, progress.Found = status, true
	progress.Terminal = status == "done" || status == "error" || status == "canceled" || status == "partlyDone"
	if status == "error" || status == "canceled" || status == "partlyDone" {
		progress.Failed = true
	}
	if !progress.Failed {
		progress.Reason = ""
	}
	if status == "done" && (progress.Failed || progress.Backup != intent.BackupName || progress.PITR != int64(intent.OplogSeconds)) {
		return fail()
	}
	return progress, nil
}

// restoreReason keeps only the plain words of a PBM error (top level, else
// the replica set's). A word starts and ends with a letter, may contain
// hyphens and apostrophes, and may end with one colon or comma. Anything
// carrying digits, dots, slashes, quotes, "=" or "@" (names, paths, hosts,
// addresses, timestamps, credentials) is dropped; the result is capped at 200
// bytes.
func restoreReason(message string) string {
	var words []string
	size := 0
	for _, field := range strings.Fields(message) {
		word := strings.TrimRight(field, ":,")
		if len(field)-len(word) > 1 || !plainWord(word) {
			continue
		}
		if size+len(field)+1 > 200 {
			break
		}
		words = append(words, field)
		size += len(field) + 1
	}
	return strings.Join(words, " ")
}

func plainWord(word string) bool {
	if word == "" || len(word) > 40 || !letter(rune(word[0])) || !letter(rune(word[len(word)-1])) {
		return false
	}
	for _, r := range word {
		if !letter(r) && r != '-' && r != '\'' {
			return false
		}
	}
	return true
}

func letter(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }
