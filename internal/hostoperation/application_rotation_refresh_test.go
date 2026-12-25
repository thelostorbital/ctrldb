// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"regexp"
	"testing"
	"time"
)

func rotationRenewedRequest(t *testing.T, previous ApplicationRotationRequest) ApplicationRotationRequest {
	t.Helper()
	next := previous
	next.IssuedAt = previous.IssuedAt.Add(time.Second)
	next.ValidUntil = previous.ValidUntil.Add(time.Second)
	next.Lock = bytes.Clone(previous.Lock)
	replace := func(name, value string) {
		encoded, _ := json.Marshal(value)
		next.Lock = regexp.MustCompile(`"`+name+`":"[^"]*"`).ReplaceAll(next.Lock, append([]byte(`"`+name+`":`), encoded...))
	}
	replace("heartbeatAt", next.IssuedAt.Format(time.RFC3339Nano))
	replace("leaseUntil", next.IssuedAt.Add(5*time.Minute).Format(time.RFC3339Nano))
	next.Lock = bytes.Replace(next.Lock, []byte(`"heartbeatSequence":1`), []byte(`"heartbeatSequence":2`), 1)
	replace("recordSha256", "")
	replace("recordSha256", maintenanceDigest(next.Lock))
	next.LockGeneration = "1000"
	return next
}

func TestApplicationRotationRefreshRequiresIdenticalUnexpiredReview(t *testing.T) {
	_, _, _, _, review := rotationReviewFixture(t)
	first := rotationRequestFixture(t, review)
	previous, err := ParseApplicationRotationRequest(rotationRequestBytes(t, first), first.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, renewed := range []bool{false, true} {
		nextWire := first
		nextWire.IssuedAt = first.IssuedAt.Add(time.Second)
		nextWire.ValidUntil = first.ValidUntil.Add(time.Second)
		if renewed {
			nextWire = rotationRenewedRequest(t, first)
		}
		now := nextWire.IssuedAt.Add(time.Second)
		next, err := ParseApplicationRotationRequest(rotationRequestBytes(t, nextWire), now)
		if err != nil || !previous.CanRefresh(next, now) {
			t.Fatal("continuous refresh refused", renewed, err)
		}
		if previous.CanRefresh(next, previous.request.ValidUntil) || previous.CanRefresh(next, now.In(time.FixedZone("not UTC", 0))) || next.CanRefresh(previous, now) || previous.CanRefresh(previous, now) || (ParsedApplicationRotationRequest{}).CanRefresh(next, now) {
			t.Fatal("expired, reverse, replay or uninitialized refresh accepted")
		}
		for _, fault := range []string{"review", "approval", "acquisition", "generation", "same-issued", "no-extension", "expired-next", "future-next", "binding"} {
			t.Run(fault, func(t *testing.T) {
				bad := next
				switch fault {
				case "review":
					bad.request.Review.SecretMetadataSHA256 = previous.request.Review.ProtectionSHA256
				case "approval":
					bad.request.ApprovalSHA256 = "changed"
				case "acquisition":
					bad.request.AcquisitionSHA256 = "changed"
				case "generation":
					if renewed {
						bad.request.LockGeneration = first.LockGeneration
					} else {
						bad.request.LockGeneration = "1001"
					}
				case "same-issued":
					bad.request.IssuedAt = first.IssuedAt
				case "no-extension":
					bad.request.ValidUntil = first.ValidUntil
				case "expired-next":
					bad.request.ValidUntil = now
				case "future-next":
					bad.request.IssuedAt = now.Add(time.Second)
				case "binding":
					bad.binding.OperationID = "op-bbbbbbbbbbbbbbbb"
				}
				if previous.CanRefresh(bad, now) {
					t.Fatal("changed refresh accepted")
				}
			})
		}
	}
}
