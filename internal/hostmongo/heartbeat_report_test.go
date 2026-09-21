// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"testing"
	"time"
)

func TestHeartbeatReportChecksIndependentScopeVersionsAndFreshness(t *testing.T) {
	a, h, id, now := heartbeatFixture()
	first, err := parseSnapshot(rawBSON(t, reply(a)), rawBSON(t, h), id, now)
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.Heartbeat.Increment++
	second.ClusterTime = second.Heartbeat
	second.ObservedAt = now.Add(6 * time.Second)
	for _, fault := range []string{"valid", "storage-unconfigured", "wrong-member", "wrong-replica", "both-wrong-version", "invalid-registry", "zero-registry", "upper-registry", "same-heartbeat", "future-heartbeat", "old-heartbeat", "cluster-skew", "before-admission", "future-verified", "stale-verified", "delayed-verification", "non-UTC", "long-interval"} {
		t.Run(fault, func(t *testing.T) {
			one, two := first, second
			expected := id
			start, verified, at := now.Add(-time.Second), second.ObservedAt.Add(time.Second), second.ObservedAt.Add(2*time.Second)
			switch fault {
			case "storage-unconfigured":
				one.StorageHealthy = false
				two.StorageHealthy = false
			case "wrong-member":
				expected.MemberDNS = "other.example.invalid"
			case "wrong-replica":
				expected.ReplicaSet = "other"
			case "both-wrong-version":
				one.PBMVersion = "2.14.0"
				two.PBMVersion = one.PBMVersion
			case "invalid-registry":
				one.RegistryID = "bad"
				two.RegistryID = "bad"
			case "zero-registry":
				one.RegistryID = "000000000000000000000000"
				two.RegistryID = one.RegistryID
			case "upper-registry":
				one.RegistryID = "ABCDEF0123456789ABCDEF01"
				two.RegistryID = one.RegistryID
			case "same-heartbeat":
				two.Heartbeat = one.Heartbeat
			case "future-heartbeat":
				two.Heartbeat.Seconds = two.ClusterTime.Seconds + 1
			case "old-heartbeat":
				two.Heartbeat.Seconds = two.ClusterTime.Seconds - 31
			case "cluster-skew":
				two.ClusterTime.Seconds = uint32(two.ObservedAt.Unix() + 31)
			case "before-admission":
				start = one.ObservedAt.Add(time.Second)
			case "future-verified":
				verified = at.Add(time.Second)
			case "stale-verified":
				at = verified.Add(31 * time.Second)
			case "delayed-verification":
				verified = two.ObservedAt.Add(31 * time.Second)
				at = verified
			case "non-UTC":
				two.ObservedAt = two.ObservedAt.In(time.FixedZone("other", 0))
			case "long-interval":
				two.ObservedAt = one.ObservedAt.Add(61 * time.Second)
				two.ClusterTime.Seconds = uint32(two.ObservedAt.Unix())
				two.Heartbeat = two.ClusterTime
				verified = two.ObservedAt
				at = verified
			}
			err := VerifyHeartbeatReport(one, two, expected, start, verified, at)
			if (err == nil) != (fault == "valid" || fault == "storage-unconfigured") {
				t.Fatal("unexpected report validation", err)
			}
		})
	}
}
