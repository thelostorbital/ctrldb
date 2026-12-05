// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import "go.mongodb.org/mongo-driver/v2/bson"

func pbmStorageIndexesCommand() bson.D {
	// Three entries expose an unexpected additional index. An open cursor is
	// rejected, not silently treated as complete evidence.
	return bson.D{{Key: "listIndexes", Value: "pbmConfig"}, {Key: "cursor", Value: bson.D{{Key: "batchSize", Value: int32(3)}}}}
}

// verifyPBMStorageIndexes verifies the exact bootstrap index contract. In
// particular, sparse/partial indexes do not protect the absent profile field.
// This is read evidence, not collection ownership or atomic write authority.
func verifyPBMStorageIndexes(result bson.Raw) error {
	top, err := document(result, "cursor ok $clusterTime operationTime")
	if err != nil || !number(top["ok"], 1) {
		return errStorageObservation
	}
	cursor, err := subdocument(top["cursor"], "firstBatch id ns")
	if err != nil || len(cursor) != 3 || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmConfig") {
		return errStorageObservation
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return errStorageObservation
	}
	items, err := batch.Values()
	if err != nil || len(items) != 2 {
		return errStorageObservation
	}
	seen := map[string]bool{}
	for _, item := range items {
		index, err := subdocument(item, "v key name unique")
		if err != nil || !integer(index["v"], 2) {
			return errStorageObservation
		}
		name, ok := index["name"].StringValueOK()
		if !ok || seen[name] {
			return errStorageObservation
		}
		seen[name] = true
		field := "_id"
		switch name {
		case "_id_":
			if len(index) != 3 {
				return errStorageObservation
			}
		case "ctrldb_default_profile":
			field = "profile"
			if len(index) != 4 || !boolean(index["unique"], true) {
				return errStorageObservation
			}
		default:
			return errStorageObservation
		}
		key, err := subdocument(index["key"], field)
		if err != nil || len(key) != 1 || !integer(key[field], 1) {
			return errStorageObservation
		}
	}
	return nil
}
