// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// PBMPITRMaintenanceState describes configuration only, never a drained worker
// or protected oplog bytes. Storage.ConfigurationSHA256 identifies the original
// approved configuration; Enabled separately describes the maintenance state.
// A paused state must never satisfy the ordinary storage/protection observer.
type PBMPITRMaintenanceState struct {
	Storage PBMStorageSnapshot `json:"storage"`
	Enabled bool               `json:"enabled"`
}

type PBMPITRMaintenanceIntent struct {
	Previous       PBMPITRMaintenanceState `json:"previous"`
	Enabled        bool                    `json:"enabled"`
	Epoch          Timestamp               `json:"epoch"`
	DocumentSHA256 string                  `json:"documentSHA256"`
}

// PBMPITRMaintenanceAuthority must bind the exact original configuration,
// current host/process custody and continuous maintenance ownership. Before
// consumes one admission and durably records the intent. Resume must additionally
// bind the original acknowledged pause lineage. Any ambiguous dispatch remains
// held; matching later state does not authorize retry or compensation.
type PBMPITRMaintenanceAuthority interface {
	BeforePBMPITRMaintenance(context.Context, PBMPITRMaintenanceIntent) error
	RevalidatePBMPITRMaintenance(context.Context, PBMPITRMaintenanceIntent) error
	RecordPBMPITRMaintenance(context.Context, PBMPITRMaintenanceIntent, PBMPITRMaintenanceState) error
}

// SetPBMPITRForMaintenance conditionally changes only enabled and epoch in the
// exact existing configuration. It does not stop any process or prove draining.
// Callers must retain ownership through separate worker/byte verification.
func SetPBMPITRForMaintenance(ctx context.Context, id Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration, previous PBMPITRMaintenanceState, enabled bool, authority PBMPITRMaintenanceAuthority) (out PBMPITRMaintenanceState, err error) {
	if ctx == nil || ctx.Err() != nil || authority == nil || previous.Enabled == enabled {
		return out, errStorageObservation
	}
	if _, err := maintenancePBMProjection(desired, previous.Enabled); err != nil {
		return out, errStorageObservation
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return out, errStorageObservation
	}
	// The change runs four authority callbacks that each re-read the cloud lock
	// owner (several seconds at live provider speed); a 30 s cap expired
	// mid-change in live attempt 158. The maintenance stage context is bounded
	// by the signed command's deadline; this cap matches the two-minute signed
	// request lifetime.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client, err := mongo.Connect(opts)
	if err != nil {
		return out, errStorageObservation
	}
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if client.Disconnect(closeCtx) != nil {
			out, err = PBMPITRMaintenanceState{}, errStorageObservation
		}
	}()
	return setPBMPITRForMaintenance(ctx, id, desired, previous, enabled, authority, func(ctx context.Context, c bson.D) (bson.Raw, error) {
		return pbmCommand(ctx, client.Database("admin"), c)
	})
}

func maintenancePBMProjection(desired host.PBMStorageConfiguration, enabled bool) (bson.Raw, error) {
	expected, err := expectedPBMStorage(desired)
	if err != nil || !boolean(expected.Lookup("pitr", "enabled"), true) {
		return nil, errStorageObservation
	}
	return changePBMPITRFields(expected, enabled, Timestamp{}, false)
}

// Rebuild ordered documents without maps; preserve all fields and BSON types.
func changePBMPITRFields(raw bson.Raw, enabled bool, epoch Timestamp, replaceEpoch bool) (bson.Raw, error) {
	var doc bson.D
	if bson.Unmarshal(raw, &doc) != nil {
		return nil, errStorageObservation
	}
	for i := range doc {
		switch doc[i].Key {
		case "pitr":
			pitr, ok := doc[i].Value.(bson.D)
			if !ok {
				return nil, errStorageObservation
			}
			for j := range pitr {
				if pitr[j].Key == "enabled" {
					pitr[j].Value = enabled
				}
			}
			doc[i].Value = pitr
		case "epoch":
			if replaceEpoch {
				doc[i].Value = bson.Timestamp{T: epoch.Seconds, I: epoch.Increment}
			}
		}
	}
	return bson.Marshal(doc)
}

func setPBMPITRForMaintenance(ctx context.Context, id Identity, desired host.PBMStorageConfiguration, previous PBMPITRMaintenanceState, enabled bool, authority PBMPITRMaintenanceAuthority, command func(context.Context, bson.D) (bson.Raw, error)) (PBMPITRMaintenanceState, error) {
	fail := func() (PBMPITRMaintenanceState, error) { return PBMPITRMaintenanceState{}, errStorageObservation }
	if ctx == nil || ctx.Err() != nil || !id.valid() || authority == nil || command == nil || previous.Enabled == enabled {
		return fail()
	}
	expected, err := maintenancePBMProjection(desired, previous.Enabled)
	if err != nil {
		return fail()
	}
	target, err := maintenancePBMProjection(desired, enabled)
	if err != nil {
		return fail()
	}
	indexes, err := command(ctx, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return fail()
	}
	found, err := command(ctx, pbmStorageFindCommand())
	if err != nil {
		return fail()
	}
	hello, err := command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil {
		return fail()
	}
	before, err := parsePBMStorageExpected(found, hello, id, desired, expected, walltime.Now())
	if err != nil || before.ConfigID != previous.Storage.ConfigID || before.DocumentSHA256 != previous.Storage.DocumentSHA256 || before.ConfigurationSHA256 != previous.Storage.ConfigurationSHA256 || before.ManifestSHA256 != previous.Storage.ManifestSHA256 || before.Epoch != previous.Storage.Epoch || !before.ClusterTime.after(before.Epoch) {
		return fail()
	}
	// parsePBMStorageExpected has validated the complete one-document cursor.
	items, err := found.Lookup("cursor", "firstBatch").Array().Values()
	if err != nil || len(items) != 1 {
		return fail()
	}
	original := items[0].Document()
	updated, err := changePBMPITRFields(original, enabled, before.ClusterTime, true)
	if err != nil {
		return fail()
	}
	sum := sha256.Sum256(updated)
	intent := PBMPITRMaintenanceIntent{PBMPITRMaintenanceState{before, previous.Enabled}, enabled, before.ClusterTime, hex.EncodeToString(sum[:])}
	if authority.BeforePBMPITRMaintenance(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	// The conditional update protects the interval after this fresh read. Index
	// custody excludes additional default configuration documents.
	indexes, err = command(ctx, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return fail()
	}
	if authority.RevalidatePBMPITRMaintenance(ctx, intent) != nil || ctx.Err() != nil {
		return fail()
	}
	changed, err := command(ctx, pbmPITRMaintenanceCommand(original, enabled, intent.Epoch))
	if err != nil || !acknowledgedPBMPITRMaintenance(changed) || ctx.Err() != nil {
		return fail()
	}
	if authority.RevalidatePBMPITRMaintenance(ctx, intent) != nil {
		return fail()
	}
	indexes, err = command(ctx, pbmStorageIndexesCommand())
	if err != nil || verifyPBMStorageIndexes(indexes) != nil {
		return fail()
	}
	found, err = command(ctx, pbmStorageFindCommand())
	if err != nil {
		return fail()
	}
	hello, err = command(ctx, bson.D{{Key: "hello", Value: 1}})
	if err != nil {
		return fail()
	}
	after, err := parsePBMStorageExpected(found, hello, id, desired, target, walltime.Now())
	if err != nil || after.ConfigID != before.ConfigID || after.DocumentSHA256 != intent.DocumentSHA256 || after.Epoch != intent.Epoch || before.ClusterTime.after(after.ClusterTime) {
		return fail()
	}
	result := PBMPITRMaintenanceState{after, enabled}
	if authority.RevalidatePBMPITRMaintenance(ctx, intent) != nil || ctx.Err() != nil || authority.RecordPBMPITRMaintenance(ctx, intent, result) != nil {
		return fail()
	}
	return result, nil
}

func pbmPITRMaintenanceCommand(original bson.Raw, enabled bool, epoch Timestamp) bson.D {
	// Whole-document equality rejects additions as well as changed values. BSON
	// numeric comparison permits equivalent numeric types, so constrain every
	// numeric leaf's type too. The parser admits only the fixed PBM schema.
	checks := bson.A{bson.D{{Key: "$eq", Value: bson.A{"$$ROOT", bson.D{{Key: "$literal", Value: original}}}}}}
	checks = appendPBMNumericTypes(checks, original, "")
	predicate := bson.D{{Key: "_id", Value: original.Lookup("_id").ObjectID()}, {Key: "$expr", Value: bson.D{{Key: "$and", Value: checks}}}}
	update := bson.D{{Key: "q", Value: predicate}, {Key: "u", Value: bson.D{{Key: "$set", Value: bson.D{{Key: "pitr.enabled", Value: enabled}, {Key: "epoch", Value: bson.Timestamp{T: epoch.Seconds, I: epoch.Increment}}}}}}, {Key: "multi", Value: false}, {Key: "upsert", Value: false}, {Key: "collation", Value: bson.D{{Key: "locale", Value: "simple"}}}}
	return bson.D{{Key: "update", Value: "pbmConfig"}, {Key: "updates", Value: bson.A{update}}, {Key: "ordered", Value: true}, {Key: "writeConcern", Value: bson.D{{Key: "w", Value: "majority"}, {Key: "wtimeout", Value: int32(5000)}}}}
}

func appendPBMNumericTypes(checks bson.A, doc bson.Raw, prefix string) bson.A {
	fields, _ := doc.Elements() // Only called after complete schema validation.
	for _, field := range fields {
		path := prefix + field.Key()
		value := field.Value()
		if value.Type == bson.TypeEmbeddedDocument {
			checks = appendPBMNumericTypes(checks, value.Document(), path+".")
			continue
		}
		var kind string
		switch value.Type {
		case bson.TypeInt32:
			kind = "int"
		case bson.TypeInt64:
			kind = "long"
		case bson.TypeDouble:
			kind = "double"
		default:
			continue
		}
		checks = append(checks, bson.D{{Key: "$eq", Value: bson.A{bson.D{{Key: "$type", Value: "$" + path}}, kind}}})
	}
	return checks
}

func acknowledgedPBMPITRMaintenance(raw bson.Raw) bool {
	fields, err := document(raw, "ok n nModified $clusterTime operationTime opTime electionId")
	if err != nil || !integer(fields["nModified"], 1) {
		return false
	}
	// Reuse strict majority acknowledgement metadata validation after removing
	// the update-only count; unknown/error/upsert fields were rejected above.
	elements, err := raw.Elements()
	if err != nil {
		return false
	}
	doc := bson.D{}
	for _, element := range elements {
		if element.Key() != "nModified" {
			doc = append(doc, bson.E{Key: element.Key(), Value: element.Value()})
		}
	}
	reduced, err := bson.Marshal(doc)
	return err == nil && acknowledgedPBMInsert(reduced)
}
