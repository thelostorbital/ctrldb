// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"strings"
	"testing"
	"time"
)

func TestApplicationObservationMatchesEntireOriginalPairAndFreshSamples(t *testing.T) {
	_, proof, _, h, v := rotationReviewFixture(t)
	for _, fault := range []string{"none", "both-active", "schema", "grant", "config", "receipt", "resource", "missing-pair", "original-uuid", "current-uuid", "owner", "role-state", "zero-uuid", "duplicate-uuid", "stale", "future", "expired", "long-validity", "pre-inspection", "count-node", "count-user", "negative-count", "incomplete-order", "count-after-user", "wrong-original-operation"} {
		t.Run(fault, func(t *testing.T) {
			o := v.Observation
			o.Pairs = append([]ApplicationPairObservation(nil), o.Pairs...)
			original := h.receipt
			original.Profiles = append([]AccessProfileReceipt(nil), original.Profiles...)
			started := v.CreatedAt.Add(-time.Second)
			now := v.CreatedAt
			switch fault {
			case "both-active":
				o.Pairs[0].B.State = "active"
			case "schema":
				o.Schema = "foreign"
			case "grant":
				o.AuthorizationSHA256 = strings.Repeat("f", 64)
			case "config":
				o.ConfigurationSHA256 = strings.Repeat("f", 64)
			case "receipt":
				o.OriginalReceiptSHA256 = strings.Repeat("f", 64)
			case "resource":
				o.Resources.InstanceID = "999"
			case "missing-pair":
				o.Pairs = nil
			case "original-uuid":
				o.Pairs[0].OriginalA.UserID = strings.Repeat("a", 32)
			case "current-uuid":
				o.Pairs[0].A.UserID = strings.Repeat("a", 32)
			case "owner":
				o.Pairs[0].A.OperationID = "op-ffffffffffffffff"
			case "role-state":
				o.Pairs[0].A.State = "unknown"
			case "zero-uuid":
				o.Pairs[0].A.UserID = strings.Repeat("0", 32)
			case "duplicate-uuid":
				o.Pairs[0].B.UserID = o.Pairs[0].A.UserID
			case "stale":
				o.Pairs[0].A.ObservedAt = now.Add(-2 * time.Minute)
			case "future":
				o.ObservedAt = now.Add(time.Second)
			case "expired":
				o.ValidUntil = now
			case "long-validity":
				o.ValidUntil = now.Add(time.Minute)
			case "pre-inspection":
				started = now
			case "count-node":
				o.Pairs[0].ConnectionsA.Node = "foreign.example.internal"
			case "count-user":
				o.Pairs[0].ConnectionsA.User = "foreign-a"
			case "negative-count":
				o.Pairs[0].ConnectionsA.Idle = -1
			case "incomplete-order":
				o.Pairs[0].ConnectionsB.StartedAt = o.Pairs[0].ConnectionsA.ObservedAt.Add(-time.Nanosecond)
			case "count-after-user":
				o.Pairs[0].ConnectionsB.ObservedAt = now
			case "wrong-original-operation":
				original.Profiles[0].Identity.OperationID = "op-ffffffffffffffff"
			}
			want := fault == "none" || fault == "both-active"
			if got := o.MatchesOriginal(proof, h.desired, original, started, now); got != want {
				t.Fatal("observation mismatch", fault, got)
			}
		})
	}
}
