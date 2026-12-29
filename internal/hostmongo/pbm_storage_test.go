// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func storageFixture(t *testing.T) (host.PBMStorageConfiguration, bson.D) {
	t.Helper()
	raw, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err = json.Unmarshal(doc.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	spec := wire["spec"].(map[string]any)
	spec["topology"].(map[string]any)["target"] = "single-member"
	spec["gcp"].(map[string]any)["networkProvisioning"] = map[string]any{"cidr": "10.20.0.0/24", "router": "ctrldb-staging-router", "nat": "ctrldb-staging-nat"}
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
	pbm := spec["pbm"].(map[string]any)
	pbm["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
	pbm["backup"].(map[string]any)["parallelCollections"] = 1
	raw, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedPBMStorage(c)
	if err != nil {
		t.Fatal(err)
	}
	// Produced by the actual pinned upstream config.Parse and BSON encoder,
	// commit 9641a911c853ecc79614816c0266cb53819cd5df, using synthetic input.
	raw, err = os.ReadFile("testdata/pbm-storage-v2.15.json")
	if err != nil {
		t.Fatal(err)
	}
	var actual bson.D
	if err = bson.UnmarshalExtJSON(raw, true, &actual); err != nil {
		t.Fatal(err)
	}
	_, _, _, now := heartbeatFixture()
	actual = setField(actual, "epoch", bson.Timestamp{T: uint32(now.Unix() - 10), I: 1})
	actual = setField(actual, "_id", bson.NewObjectID())
	return desired, actual
}

func storageReply(docs ...bson.D) bson.D {
	items := bson.A{}
	for _, d := range docs {
		items = append(items, d)
	}
	return bson.D{{Key: "ok", Value: float64(1)}, {Key: "cursor", Value: bson.D{{Key: "ns", Value: "admin.pbmConfig"}, {Key: "id", Value: int64(0)}, {Key: "firstBatch", Value: items}}}}
}

func changeStorageField(d bson.D, path []string, value any) bson.D {
	if len(path) == 1 {
		return setField(d, path[0], value)
	}
	for _, e := range d {
		if e.Key == path[0] {
			return setField(d, path[0], changeStorageField(e.Value.(bson.D), path[1:], value))
		}
	}
	panic("invalid test field path")
}

func TestStorageReadbackMatchesPinnedUpstreamSerialization(t *testing.T) {
	desired, actual := storageFixture(t)
	_, hello, id, now := heartbeatFixture()
	got, err := parsePBMStorage(rawBSON(t, storageReply(actual)), rawBSON(t, hello), id, desired, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.ManifestSHA256 != desired.ManifestRevision() || got.ConfigurationSHA256 != desired.SHA256() || len(got.DocumentSHA256) != 64 || len(got.ConfigID) != 24 || got.Epoch.Seconds != uint32(now.Unix()-10) || got.ObservedAt != now {
		t.Fatal("storage readback lost input or provider identity binding")
	}
	// BSON field order is not semantically significant.
	for left, right := 0, len(actual)-1; left < right; left, right = left+1, right-1 {
		actual[left], actual[right] = actual[right], actual[left]
	}
	if _, err := parsePBMStorage(rawBSON(t, storageReply(actual)), rawBSON(t, hello), id, desired, now); err != nil {
		t.Fatal("reordered fields rejected", err)
	}
}

func TestStorageReadbackRejectsDriftAndUntrustedShapes(t *testing.T) {
	desired, base := storageFixture(t)
	_, hello, id, now := heartbeatFixture()
	cases := []struct {
		name  string
		path  []string
		value any
	}{
		{"destination", []string{"storage", "gcs", "bucket"}, "different-example-bucket"},
		{"prefix", []string{"storage", "gcs", "prefix"}, "different"},
		{"static credential", []string{"storage", "gcs", "credentials", "privateKey"}, "synthetic-secret-must-not-escape"},
		{"identity disabled", []string{"storage", "gcs", "credentials", "workloadIdentity"}, false},
		{"unknown credential", []string{"storage", "gcs", "credentials", "token"}, "synthetic-token"},
		{"unexpected retry", []string{"storage", "gcs", "retryer", "maxAttempts"}, int32(99)},
		{"chunk size type", []string{"storage", "gcs", "chunkSize"}, float64(10485760)},
		{"pitr disabled", []string{"pitr", "enabled"}, false},
		{"interval", []string{"pitr", "oplogSpanMin"}, float64(16)},
		{"interval coerced", []string{"pitr", "oplogSpanMin"}, int32(15)},
		{"compression", []string{"backup", "compression"}, "gzip"},
		{"workers", []string{"backup", "numParallelCollections"}, int32(4)},
		{"profile", []string{"profile"}, true},
		{"unknown", []string{"unknown"}, true},
		{"zero id", []string{"_id"}, bson.NilObjectID},
		{"wrong id type", []string{"_id"}, "synthetic"},
		{"zero epoch", []string{"epoch"}, bson.Timestamp{}},
		{"future epoch", []string{"epoch"}, bson.Timestamp{T: uint32(now.Unix() + 1)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actual := changeStorageField(base, tc.path, tc.value)
			got, err := parsePBMStorage(rawBSON(t, storageReply(actual)), rawBSON(t, hello), id, desired, now)
			if err != errStorageObservation || got != (PBMStorageSnapshot{}) {
				t.Fatal("drift accepted or untrusted diagnostic exposed")
			}
		})
	}
	for _, fault := range []string{"empty", "extra", "cursor", "namespace", "duplicate", "nested duplicate", "missing", "foreign hello", "zero desired", "cancelled", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			actual, h, want := append(bson.D(nil), base...), hello, desired
			response := storageReply(actual)
			switch fault {
			case "empty":
				response = storageReply()
			case "extra":
				response = storageReply(actual, actual)
			case "cursor":
				response = changeStorageField(response, []string{"cursor", "id"}, int64(1))
			case "namespace":
				response = changeStorageField(response, []string{"cursor", "ns"}, "other.pbmConfig")
			case "duplicate":
				response = storageReply(append(actual, bson.E{Key: "epoch", Value: bson.Timestamp{T: uint32(now.Unix() - 10), I: 1}}))
			case "nested duplicate":
				pitr := rawBSON(t, actual).Lookup("pitr").Document()
				var d bson.D
				if err := bson.Unmarshal(pitr, &d); err != nil {
					t.Fatal(err)
				}
				d = append(d, bson.E{Key: "enabled", Value: true})
				response = storageReply(setField(actual, "pitr", d))
			case "missing":
				response = storageReply(actual[1:])
			case "foreign hello":
				h = setField(h, "setName", "other")
			case "zero desired":
				want = host.PBMStorageConfiguration{}
			case "cancelled":
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				got, err := ObservePBMStorage(ctx, id, nil, host.Secret{}, desired)
				if err != errStorageObservation || got != (PBMStorageSnapshot{}) {
					t.Fatal("cancelled read attempted")
				}
				return
			}
			raw := rawBSON(t, response)
			if fault == "trailing" {
				raw = append(raw, 0)
			}
			got, err := parsePBMStorage(raw, rawBSON(t, h), id, want, now)
			if err != errStorageObservation || got != (PBMStorageSnapshot{}) {
				t.Fatal("untrusted state accepted", fault)
			}
		})
	}
}

// Approval hashes bind bytes as well as semantic configuration. Check nested
// document ordering over repeated renders and compatibility with pinned PBM.
func TestPBMStorageEncodingStable(t *testing.T) {
	desired, upstream := storageFixture(t)
	first, err := expectedPBMStorage(desired)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"storage", "pitr", "backup"} {
		if !samePBMDocument(first.Lookup(field).Document(), rawBSON(t, upstream).Lookup(field).Document()) {
			t.Fatalf("changed pinned PBM schema: %s", field)
		}
	}
	for range 128 {
		next, err := expectedPBMStorage(desired)
		if err != nil || !bytes.Equal(first, next) {
			t.Fatal("PBM configuration bytes changed between identical renders")
		}
	}
}
