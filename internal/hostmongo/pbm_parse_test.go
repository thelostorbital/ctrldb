// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func heartbeatFixture() (bson.D, bson.D, Identity, time.Time) {
	id := Identity{"example", "db.example.internal"}
	now := time.Date(2026, 9, 17, 1, 0, 0, 0, time.UTC)
	stamp := bson.Timestamp{T: uint32(now.Unix()), I: 2}
	status := bson.D{{Key: "ok", Value: true}, {Key: "e", Value: ""}}
	agent := bson.D{
		{Key: "_id", Value: bson.NewObjectID()}, {Key: "n", Value: id.MemberDNS + ":27017"}, {Key: "rs", Value: id.ReplicaSet},
		{Key: "s", Value: int32(1)}, {Key: "str", Value: "PRIMARY"}, {Key: "hdn", Value: false}, {Key: "psv", Value: false}, {Key: "arb", Value: false},
		{Key: "delay", Value: int32(0)}, {Key: "repl_lag", Value: int64(0)}, {Key: "v", Value: pbmVersion}, {Key: "mv", Value: mongoVersion},
		{Key: "pbms", Value: status}, {Key: "nodes", Value: status}, {Key: "stors", Value: bson.D{{Key: "ok", Value: false}, {Key: "e", Value: "private diagnostic must not escape"}}},
		{Key: "hb", Value: stamp}, {Key: "e", Value: ""},
	}
	hello := bson.D{
		{Key: "ok", Value: float64(1)}, {Key: "isWritablePrimary", Value: true}, {Key: "secondary", Value: false}, {Key: "readOnly", Value: false},
		{Key: "setName", Value: id.ReplicaSet}, {Key: "me", Value: id.MemberDNS + ":27017"}, {Key: "primary", Value: id.MemberDNS + ":27017"},
		{Key: "hosts", Value: bson.A{id.MemberDNS + ":27017"}}, {Key: "localTime", Value: now},
		{Key: "$clusterTime", Value: bson.D{{Key: "clusterTime", Value: stamp}}},
	}
	return agent, hello, id, now
}

func rawBSON(t *testing.T, value any) bson.Raw {
	t.Helper()
	raw, err := bson.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func reply(agent ...bson.D) bson.D {
	items := bson.A{}
	for _, a := range agent {
		items = append(items, a)
	}
	return bson.D{{Key: "ok", Value: float64(1)}, {Key: "cursor", Value: bson.D{{Key: "ns", Value: "admin.pbmAgents"}, {Key: "id", Value: int64(0)}, {Key: "firstBatch", Value: items}}}}
}
func setField(d bson.D, key string, value any) bson.D {
	out := append(bson.D(nil), d...)
	for i := range out {
		if out[i].Key == key {
			out[i].Value = value
			return out
		}
	}
	return append(out, bson.E{Key: key, Value: value})
}

func TestHeartbeatRequiresExactIdentityAndCurrentHealthyNode(t *testing.T) {
	for _, fault := range []string{"none", "node", "replica", "version", "mongo version", "hidden", "passive", "arbiter", "delay", "lag", "secondary", "state string", "state type", "unknown", "space key", "duplicate", "missing", "bad registry", "top error", "pbm unhealthy", "node unhealthy", "nested duplicate", "storage contradiction", "storage missing", "old", "future", "clock skew", "foreign hello", "extra host", "readonly", "unknown hello"} {
		t.Run(fault, func(t *testing.T) {
			a, h, id, now := heartbeatFixture()
			switch fault {
			case "node":
				a = setField(a, "n", "other.example.internal:27017")
			case "replica":
				a = setField(a, "rs", "other")
			case "version":
				a = setField(a, "v", "2.14.0")
			case "mongo version":
				a = setField(a, "mv", "8.0.31")
			case "hidden":
				a = setField(a, "hdn", true)
			case "passive":
				a = setField(a, "psv", true)
			case "arbiter":
				a = setField(a, "arb", true)
			case "delay":
				a = setField(a, "delay", int32(1))
			case "lag":
				a = setField(a, "repl_lag", int64(1))
			case "secondary":
				a = setField(a, "s", int32(2))
			case "state string":
				a = setField(a, "str", "SECONDARY")
			case "state type":
				a = setField(a, "s", "1")
			case "unknown":
				a = setField(a, "unrecognized", true)
			case "space key":
				a = setField(a, "n rs", true)
			case "duplicate":
				a = append(a, bson.E{Key: "s", Value: int32(1)})
			case "missing":
				a = a[1:]
			case "bad registry":
				a = setField(a, "_id", "not an ObjectID")
			case "top error":
				a = setField(a, "e", "sensitive error")
			case "pbm unhealthy":
				a = setField(a, "pbms", bson.D{{Key: "ok", Value: false}, {Key: "e", Value: "sensitive error"}})
			case "node unhealthy":
				a = setField(a, "nodes", bson.D{{Key: "ok", Value: false}, {Key: "e", Value: "sensitive error"}})
			case "nested duplicate":
				a = setField(a, "nodes", bson.D{{Key: "ok", Value: true}, {Key: "e", Value: ""}, {Key: "ok", Value: true}})
			case "storage contradiction":
				a = setField(a, "stors", bson.D{{Key: "ok", Value: true}, {Key: "e", Value: "sensitive error"}})
			case "storage missing":
				a = setField(a, "stors", bson.D{{Key: "ok", Value: false}})
			case "old":
				a = setField(a, "hb", bson.Timestamp{T: uint32(now.Unix() - 31), I: 1})
			case "future":
				a = setField(a, "hb", bson.Timestamp{T: uint32(now.Unix()), I: 3})
			case "clock skew":
				h = setField(h, "localTime", now.Add(time.Minute))
			case "foreign hello":
				h = setField(h, "me", "other.example.internal:27017")
			case "extra host":
				h = setField(h, "hosts", bson.A{id.MemberDNS + ":27017", "other.example.internal:27017"})
			case "readonly":
				h = setField(h, "readOnly", true)
			case "unknown hello":
				h = setField(h, "unrecognized", true)
			}
			got, err := parseSnapshot(rawBSON(t, reply(a)), rawBSON(t, h), id, now)
			if fault != "none" {
				if err == nil || got != (Snapshot{}) {
					t.Fatal("invalid observation accepted")
				}
				if strings.Contains(err.Error(), "sensitive") {
					t.Fatal("provider error escaped")
				}
				return
			}
			if err != nil || got.StorageHealthy || got.Node != id.MemberDNS+":27017" || got.Heartbeat.Seconds != uint32(now.Unix()) {
				t.Fatal("valid heartbeat rejected or unconfigured storage called healthy", err)
			}
			encoded, _ := json.Marshal(got)
			if strings.Contains(string(encoded), "diagnostic") {
				t.Fatal("storage error escaped")
			}
		})
	}
}

func TestHeartbeatRejectsAmbiguousOrMalformedReply(t *testing.T) {
	a, h, id, now := heartbeatFixture()
	for _, bad := range []bson.Raw{rawBSON(t, reply()), rawBSON(t, reply(a, a)), append(rawBSON(t, reply(a)), 0), {1, 2, 3}, rawBSON(t, append(reply(a), bson.E{Key: "ok", Value: float64(1)})), rawBSON(t, setField(reply(a), "cursor", bson.D{{Key: "ns", Value: "admin.pbmAgents"}, {Key: "id", Value: int64(1)}, {Key: "firstBatch", Value: bson.A{a}}}))} {
		if _, err := parseSnapshot(bad, rawBSON(t, h), id, now); err == nil {
			t.Fatal("ambiguous/malformed reply accepted")
		}
	}
}

func TestHeartbeatEmptyRegistryDoesNotHideInvalidClock(t *testing.T) {
	for _, fault := range []string{"none", "missing", "wrong type", "stale", "future"} {
		_, h, id, now := heartbeatFixture()
		switch fault {
		case "missing":
			h = setField(h, "$clusterTime", bson.D{})
		case "wrong type":
			h = setField(h, "localTime", "not a BSON date")
		case "stale":
			h = setField(h, "$clusterTime", bson.D{{Key: "clusterTime", Value: bson.Timestamp{T: uint32(now.Unix() - 31), I: 1}}})
		case "future":
			h = setField(h, "localTime", now.Add(time.Minute))
		}
		_, err := parseSnapshot(rawBSON(t, reply()), rawBSON(t, h), id, now)
		if errors.Is(err, ErrPending) != (fault == "none") || err == nil {
			t.Fatal("invalid clock treated as a pending heartbeat", fault)
		}
	}
}

func TestHeartbeatProgressRequiresOriginalRegistryAndClock(t *testing.T) {
	a, h, id, now := heartbeatFixture()
	first, err := parseSnapshot(rawBSON(t, reply(a)), rawBSON(t, h), id, now)
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.Heartbeat.Increment++
	second.ClusterTime = second.Heartbeat
	second.ObservedAt = now.Add(6 * time.Second)
	start := now.Add(-time.Second)
	if advanced, err := Progress(first, second, start); err != nil || !advanced {
		t.Fatal("valid advancing heartbeat rejected")
	}
	for _, fault := range []string{"same", "regression", "registry", "node", "version", "time", "cluster regression", "long interval", "before process"} {
		got := second
		created := start
		switch fault {
		case "same":
			got.Heartbeat = first.Heartbeat
		case "regression":
			got.Heartbeat.Seconds--
		case "registry":
			got.RegistryID = bson.NewObjectID().Hex()
		case "node":
			got.Node = "other.example.internal:27017"
		case "version":
			got.PBMVersion = "2.14.0"
		case "time":
			got.ObservedAt = first.ObservedAt
		case "cluster regression":
			got.ClusterTime.Seconds--
		case "long interval":
			got.ObservedAt = now.Add(61 * time.Second)
		case "before process":
			created = now.Add(time.Second)
		}
		if advanced, _ := Progress(first, got, created); advanced {
			t.Fatal("heartbeat drift accepted", fault)
		}
	}
}
