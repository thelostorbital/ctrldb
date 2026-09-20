// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func storageIndexFixture() (bson.D, bson.D) {
	primary := bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "_id", Value: int32(1)}}}, {Key: "name", Value: "_id_"}}
	profile := bson.D{{Key: "v", Value: int32(2)}, {Key: "key", Value: bson.D{{Key: "profile", Value: int32(1)}}}, {Key: "name", Value: "ctrldb_default_profile"}, {Key: "unique", Value: true}}
	return primary, profile
}

func TestStorageIndexVerification(t *testing.T) {
	primary, profile := storageIndexFixture()
	for _, items := range [][]bson.D{{primary, profile}, {profile, primary}} {
		if err := verifyPBMStorageIndexes(rawBSON(t, storageReply(items...))); err != nil {
			t.Fatal("exact bootstrap indexes refused", err)
		}
	}
	for _, test := range []struct {
		name  string
		index bson.D
	}{
		{"nonunique", setField(profile, "unique", false)},
		{"unique_wrong_type", setField(profile, "unique", 1)},
		{"sparse", appendCopy(profile, bson.E{Key: "sparse", Value: true})},
		{"partial", appendCopy(profile, bson.E{Key: "partialFilterExpression", Value: bson.D{{Key: "profile", Value: bson.D{{Key: "$exists", Value: true}}}}})},
		{"collation", appendCopy(profile, bson.E{Key: "collation", Value: bson.D{{Key: "locale", Value: "en"}}})},
		{"descending", setField(profile, "key", bson.D{{Key: "profile", Value: -1}})},
		{"compound", setField(profile, "key", bson.D{{Key: "profile", Value: 1}, {Key: "_id", Value: 1}})},
		{"wrong_version", setField(profile, "v", 1)},
		{"foreign_name", setField(profile, "name", "foreign")},
		{"duplicate_field", appendCopy(profile, bson.E{Key: "unique", Value: true})},
	} {
		t.Run(test.name, func(t *testing.T) {
			if verifyPBMStorageIndexes(rawBSON(t, storageReply(primary, test.index))) == nil {
				t.Fatal("unsafe index accepted")
			}
		})
	}
	for _, items := range [][]bson.D{nil, {primary}, {profile}, {primary, primary}, {profile, profile}, {primary, profile, profile}} {
		if verifyPBMStorageIndexes(rawBSON(t, storageReply(items...))) == nil {
			t.Fatal("incomplete or ambiguous index inventory accepted")
		}
	}
}

func appendCopy(doc bson.D, field bson.E) bson.D {
	return append(append(bson.D(nil), doc...), field)
}

func TestStorageIndexRejectsUnfinishedAndMalformedResponses(t *testing.T) {
	primary, profile := storageIndexFixture()
	valid := storageReply(primary, profile)
	cursor := valid[1].Value.(bson.D)
	for _, response := range []bson.D{
		setField(valid, "ok", 0),
		setField(valid, "cursor", setField(cursor, "id", int64(42))),
		setField(valid, "cursor", setField(cursor, "ns", "admin.foreign")),
		setField(valid, "cursor", setField(cursor, "firstBatch", "invalid")),
		appendCopy(valid, bson.E{Key: "ok", Value: 1}),
		appendCopy(valid, bson.E{Key: "unknown", Value: true}),
	} {
		if verifyPBMStorageIndexes(rawBSON(t, response)) == nil {
			t.Fatal("malformed index response accepted")
		}
	}
}
