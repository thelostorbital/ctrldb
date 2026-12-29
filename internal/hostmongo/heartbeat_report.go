// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"go.mongodb.org/mongo-driver/v2/bson"
	"time"
)

// VerifyHeartbeatReport checks public snapshots received over an independently
// authenticated host channel. This is report validation, not a database read or
// proof of backups/storage protection. StorageHealthy may legitimately be false
// before configuring backup storage. The caller must bind the original claim.
func VerifyHeartbeatReport(first, second Snapshot, id Identity, notBefore, verifiedAt, now time.Time) error {
	if !id.valid() || notBefore.IsZero() || verifiedAt.IsZero() || now.IsZero() || notBefore.Location() != time.UTC || verifiedAt.Location() != time.UTC || now.Location() != time.UTC || now.Before(verifiedAt) || now.Sub(verifiedAt) > 30*time.Second || verifiedAt.Before(second.ObservedAt) || verifiedAt.Sub(second.ObservedAt) > 30*time.Second {
		return errObservation
	}
	for _, s := range []Snapshot{first, second} {
		registry, err := bson.ObjectIDFromHex(s.RegistryID)
		if err != nil || registry.IsZero() || registry.Hex() != s.RegistryID || s.ReplicaSet != id.ReplicaSet || s.Node != id.MemberDNS+":27017" || s.PBMVersion != pbmVersion || s.MongoVersion != mongoVersion || s.ObservedAt.IsZero() || s.ObservedAt.Location() != time.UTC || s.ObservedAt.Before(notBefore) || s.Heartbeat.Seconds == 0 || s.ClusterTime.Seconds == 0 || s.Heartbeat.after(s.ClusterTime) || s.ClusterTime.Seconds-s.Heartbeat.Seconds > 30 || int64(s.ClusterTime.Seconds) < s.ObservedAt.Unix()-30 || int64(s.ClusterTime.Seconds) > s.ObservedAt.Unix()+30 {
			return errObservation
		}
	}
	advanced, err := Progress(first, second, notBefore)
	if err != nil || !advanced {
		return errObservation
	}
	return nil
}
