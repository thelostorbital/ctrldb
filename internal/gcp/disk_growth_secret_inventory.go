// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"
)

type growthSecretInventory struct {
	Secret                                         escrowSinkMetadata
	Enabled, Disabled, Destroyed, BillableReplicas int64
	VersionsSHA256                                 string
}

// Metadata only: enabled and disabled versions are billed per location. A
// scheduled destruction does not earn a deletion credit. The caller supplies
// original creation custody and must prove complete pagination and fresh,
// unchanged observations before using this count as a forecast floor.
func parseGrowthSecretInventory(secret, versions []byte, identity EscrowSinkIdentity, number, environment, purpose string, regions []string, now time.Time) (growthSecretInventory, error) {
	fail := func() (growthSecretInventory, error) { return growthSecretInventory{}, errEscrowVersions }
	if !iamValidUTC(now) || !iamValidUTC(identity.CreatedAt) || now.Before(identity.CreatedAt) {
		return fail()
	}
	metadata, err := parseHostSecretSink(secret, identity, number, environment, purpose, regions)
	if err != nil || !backupAuditExactJSON(versions, "name createTime state etag clientSpecifiedPayloadChecksum replicationStatus destroyTime scheduledDestroyTime automatic userManaged replicas location") {
		return fail()
	}
	var rows []escrowVersionWire
	if decodeNetworkProviderJSON(versions, &rows) != nil || rows == nil {
		return fail()
	}
	want := slices.Clone(regions)
	slices.Sort(want)
	seen := map[uint64]bool{}
	v := growthSecretInventory{Secret: metadata}
	for i := range rows {
		r := &rows[i]
		id, name, ok := escrowVersionIdentity(r.Name, identity.Name, number)
		if !ok || seen[id] || !iamValidUTC(r.Created) || r.Created.Before(identity.CreatedAt) || r.Created.After(now) || len(r.Etag) < 3 || len(r.Etag) > 256 || r.Etag[0] != '"' || r.Etag[len(r.Etag)-1] != '"' || strings.ContainsAny(r.Etag, "\r\n\t") {
			return fail()
		}
		seen[id] = true
		r.Name = name
		if r.Destroyed != nil && (!iamValidUTC(*r.Destroyed) || r.Destroyed.Before(r.Created) || r.Destroyed.After(now) || r.State != "DESTROYED") {
			return fail()
		}
		if r.ScheduledDestroy != nil && (!iamValidUTC(*r.ScheduledDestroy) || !r.ScheduledDestroy.After(r.Created) || r.State != "DISABLED") {
			return fail()
		}
		switch r.State {
		case "ENABLED":
			v.Enabled++
		case "DISABLED":
			v.Disabled++
		case "DESTROYED":
			if r.Destroyed == nil {
				return fail()
			}
			v.Destroyed++
		default:
			return fail()
		}
		// Destroyed versions may omit replication status. No absent or automatic
		// status can stand in for the replicas of a still-billable version.
		if r.Replication.Automatic != nil {
			return fail()
		}
		if r.Replication.UserManaged == nil {
			if r.State != "DESTROYED" {
				return fail()
			}
		} else {
			actual := []string{}
			for _, replica := range r.Replication.UserManaged.Replicas {
				actual = append(actual, replica.Location)
			}
			slices.Sort(actual)
			if !slices.Equal(actual, want) {
				return fail()
			}
			slices.SortFunc(r.Replication.UserManaged.Replicas, func(a, b struct {
				Location string `json:"location"`
			}) int {
				return strings.Compare(a.Location, b.Location)
			})
		}
		if r.State != "DESTROYED" {
			count := int64(len(want))
			if v.BillableReplicas > math.MaxInt64-count {
				return fail()
			}
			v.BillableReplicas += count
		}
	}
	slices.SortFunc(rows, func(a, b escrowVersionWire) int {
		x, _, _ := escrowVersionIdentity(a.Name, identity.Name, number)
		y, _, _ := escrowVersionIdentity(b.Name, identity.Name, number)
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
		return 0
	})
	raw, err := json.Marshal(rows)
	if err != nil {
		return fail()
	}
	v.VersionsSHA256 = backupHash(raw)
	return v, nil
}
