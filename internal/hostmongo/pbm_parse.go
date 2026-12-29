// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

const helloKeys = "isWritablePrimary topologyVersion hosts setName setVersion secondary primary me electionId lastWrite maxBsonObjectSize maxMessageSizeBytes maxWriteBatchSize localTime logicalSessionTimeoutMinutes connectionId minWireVersion maxWireVersion readOnly ok $clusterTime operationTime isImplicitDefaultMajorityWC"
const agentKeys = "_id n rs s str hdn psv arb delay repl_lag v mv pv pbms nodes stors hb e"

// These versions are bound to host.MongoImage and host.PBMImage. A different
// image requires new acceptance evidence, not a permissive version fallback.
const mongoVersion, pbmVersion = "8.0.32", "2.15.0"

func verifyHello(raw bson.Raw, id Identity) error {
	doc, err := document(raw, helloKeys)
	if err != nil || !id.valid() || !number(doc["ok"], 1) || !boolean(doc["isWritablePrimary"], true) || !boolean(doc["secondary"], false) || !boolean(doc["readOnly"], false) || !textIs(doc["setName"], id.ReplicaSet) || !textIs(doc["me"], id.MemberDNS+":27017") || !textIs(doc["primary"], id.MemberDNS+":27017") {
		return errObservation
	}
	hosts, ok := doc["hosts"].ArrayOK()
	if !ok {
		return errObservation
	}
	values, err := hosts.Values()
	if err != nil || len(values) != 1 || !textIs(values[0], id.MemberDNS+":27017") {
		return errObservation
	}
	return nil
}

func parseSnapshot(result, hello bson.Raw, id Identity, now time.Time) (Snapshot, error) {
	if verifyHello(hello, id) != nil || now.IsZero() {
		return Snapshot{}, errObservation
	}
	ct, err := clusterClock(hello, now)
	if err != nil {
		return Snapshot{}, errObservation
	}
	doc, err := document(result, "cursor ok $clusterTime operationTime")
	if err != nil || !number(doc["ok"], 1) {
		return Snapshot{}, errObservation
	}
	cursor, err := subdocument(doc["cursor"], "firstBatch id ns")
	if err != nil || !integer(cursor["id"], 0) || !textIs(cursor["ns"], "admin.pbmAgents") {
		return Snapshot{}, errObservation
	}
	batch, ok := cursor["firstBatch"].ArrayOK()
	if !ok {
		return Snapshot{}, errObservation
	}
	items, err := batch.Values()
	if err == nil && len(items) == 0 {
		return Snapshot{}, ErrPending
	}
	if err != nil || len(items) != 1 {
		return Snapshot{}, errObservation
	}
	agent, err := subdocument(items[0], agentKeys)
	if err != nil || len(agent) < 17 || !textIs(agent["n"], id.MemberDNS+":27017") || !textIs(agent["rs"], id.ReplicaSet) || !integer(agent["s"], 1) || !textIs(agent["str"], "PRIMARY") || !textIs(agent["v"], pbmVersion) || !textIs(agent["mv"], mongoVersion) || !textIs(agent["e"], "") {
		return Snapshot{}, errObservation
	}
	if pv, present := agent["pv"]; present && !textIs(pv, "") {
		return Snapshot{}, errObservation
	}
	for _, key := range []string{"hdn", "psv", "arb"} {
		if !boolean(agent[key], false) {
			return Snapshot{}, errObservation
		}
	}
	for _, key := range []string{"delay", "repl_lag"} {
		if !integer(agent[key], 0) {
			return Snapshot{}, errObservation
		}
	}
	for _, key := range []string{"pbms", "nodes"} {
		status, err := subdocument(agent[key], "ok e")
		if err != nil || !boolean(status["ok"], true) || !textIs(status["e"], "") {
			return Snapshot{}, errObservation
		}
	}
	storage, err := subdocument(agent["stors"], "ok e")
	if err != nil || len(storage) != 2 {
		return Snapshot{}, errObservation
	}
	healthy, healthyOK := storage["ok"].BooleanOK()
	reason, reasonOK := storage["e"].StringValueOK()
	if !healthyOK || !reasonOK || len(reason) > 4096 || healthy && reason != "" {
		return Snapshot{}, errObservation
	}
	registry, ok := agent["_id"].ObjectIDOK()
	if !ok || registry.IsZero() {
		return Snapshot{}, errObservation
	}
	hb, ok := timestamp(agent["hb"])
	if !ok {
		return Snapshot{}, errObservation
	}
	if hb.after(ct) || ct.Seconds-hb.Seconds > 30 {
		return Snapshot{}, errObservation
	}
	return Snapshot{id.ReplicaSet, id.MemberDNS + ":27017", registry.Hex(), pbmVersion, mongoVersion, hb, ct, healthy, now.UTC()}, nil
}

func clusterClock(hello bson.Raw, now time.Time) (Timestamp, error) {
	helloDoc, err := document(hello, helloKeys)
	if err != nil || now.IsZero() {
		return Timestamp{}, errObservation
	}
	clock, err := subdocument(helloDoc["$clusterTime"], "clusterTime signature")
	if err != nil {
		return Timestamp{}, errObservation
	}
	ct, ok := timestamp(clock["clusterTime"])
	serverTime, timeOK := helloDoc["localTime"].DateTimeOK()
	skew := now.Sub(time.UnixMilli(serverTime))
	if !ok || !timeOK || skew < -30*time.Second || skew > 30*time.Second || int64(ct.Seconds) > now.Unix()+30 || int64(ct.Seconds) < now.Unix()-30 {
		return Timestamp{}, errObservation
	}
	return ct, nil
}

func document(raw bson.Raw, allowed string) (map[string]bson.RawValue, error) {
	return documentLimits(raw, allowed, 64<<10, 64)
}

// Larger bounds are restricted to explicit bulk-read callers. Existing readers
// retain their original 64 KiB / 64-element limits.
func documentLimits(raw bson.Raw, allowed string, maxBytes, maxElements int) (map[string]bson.RawValue, error) {
	if validateBSONLimits(raw, false, 0, maxBytes, maxElements) != nil {
		return nil, errObservation
	}
	elems, err := raw.Elements()
	if err != nil {
		return nil, errObservation
	}
	out := make(map[string]bson.RawValue, len(elems))
	for _, elem := range elems {
		key := elem.Key()
		if !slices.Contains(strings.Fields(allowed), key) {
			return nil, errObservation
		}
		out[key] = elem.Value()
	}
	return out, nil
}

func subdocument(value bson.RawValue, keys string) (map[string]bson.RawValue, error) {
	raw, ok := value.DocumentOK()
	if !ok {
		return nil, errObservation
	}
	return document(raw, keys)
}

// Validate complete framing, duplicate fields and canonical array indexes even
// inside fields that are not otherwise consumed. Never coerce provider types.
func validateBSON(raw bson.Raw, array bool, depth int) error {
	return validateBSONLimits(raw, array, depth, 64<<10, 64)
}
func validateBSONLimits(raw bson.Raw, array bool, depth, maxBytes, maxElements int) error {
	if maxBytes < 5 || maxElements < 1 || depth > 12 || len(raw) < 5 || len(raw) > maxBytes || int(binary.LittleEndian.Uint32(raw[:4])) != len(raw) || raw.Validate() != nil {
		return errObservation
	}
	elems, err := raw.Elements()
	if err != nil || len(elems) > maxElements {
		return errObservation
	}
	seen := map[string]bool{}
	for index, elem := range elems {
		key, value := elem.Key(), elem.Value()
		if key == "" || seen[key] || array && key != strconv.Itoa(index) {
			return errObservation
		}
		seen[key] = true
		switch value.Type {
		case bson.TypeEmbeddedDocument:
			if validateBSONLimits(value.Document(), false, depth+1, maxBytes, maxElements) != nil {
				return errObservation
			}
		case bson.TypeArray:
			if validateBSONLimits(bson.Raw(value.Array()), true, depth+1, maxBytes, maxElements) != nil {
				return errObservation
			}
		}
	}
	return nil
}

func textIs(v bson.RawValue, want string) bool {
	got, ok := v.StringValueOK()
	return ok && got == want
}
func boolean(v bson.RawValue, want bool) bool { got, ok := v.BooleanOK(); return ok && got == want }
func integer(v bson.RawValue, want int64) bool {
	if got, ok := v.Int32OK(); ok {
		return int64(got) == want
	}
	got, ok := v.Int64OK()
	return ok && got == want
}
func number(v bson.RawValue, want int64) bool {
	if integer(v, want) {
		return true
	}
	got, ok := v.DoubleOK()
	return ok && got == float64(want)
}
func timestamp(v bson.RawValue) (Timestamp, bool) {
	t, i, ok := v.TimestampOK()
	return Timestamp{t, i}, ok && t != 0
}
