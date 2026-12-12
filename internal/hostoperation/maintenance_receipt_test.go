// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMaintenanceIntentReceiptBindings(t *testing.T) {
	review := maintenanceWireFixture(t)
	started := review.CreatedAt.Add(time.Second)
	wire := maintenanceRequestFixture(t, review, started)
	request, err := ParseMaintenanceRequest(marshalMaintenance(t, wire), started)
	if err != nil {
		t.Fatal(err)
	}
	now := started.Add(time.Second)
	authorization := strings.Repeat("a", 64)
	good := MaintenanceIntent{"HostMaintenanceIntentV1", review.OperationID, review.Action, request.SHA256(), authorization, "1000", wire.LockGeneration, review.ServiceEvidenceSHA256, now}
	if !good.Matches(request, authorization, started, now) {
		t.Fatal("valid fence with separately renewed observed generation refused")
	}
	for i := 0; i < reflect.TypeOf(good).NumField(); i++ {
		field := reflect.TypeOf(good).Field(i)
		if field.Type.Kind() != reflect.String {
			continue
		}
		t.Run(field.Name, func(t *testing.T) {
			bad := good
			reflect.ValueOf(&bad).Elem().Field(i).SetString("foreign")
			if bad.Matches(request, authorization, started, now) {
				t.Fatal("changed binding accepted")
			}
		})
	}
	for _, at := range []time.Time{time.Time{}, started.Add(-time.Nanosecond), now.Add(time.Nanosecond), now.In(time.FixedZone("offset", 3600))} {
		bad := good
		bad.CreatedAt = at
		if bad.Matches(request, authorization, started, now) {
			t.Fatal("invalid receipt time accepted", at)
		}
	}
	if good.Matches(ParsedMaintenanceRequest{}, authorization, started, now) || good.Matches(request, "", started, now) ||
		good.Matches(request, authorization, started, wire.ValidUntil) || good.Matches(request, authorization, time.Time{}, now) {
		t.Fatal("missing or expired expected authority accepted")
	}
}

func TestMaintenanceRefreshReceiptBindings(t *testing.T) {
	review := maintenanceWireFixture(t)
	issued := review.CreatedAt.Add(time.Second)
	wire := maintenanceRequestFixture(t, review, issued)
	previous, err := ParseMaintenanceRequest(marshalMaintenance(t, wire), issued)
	if err != nil {
		t.Fatal(err)
	}
	wire.IssuedAt = issued.Add(20 * time.Second)
	wire.ValidUntil = issued.Add(80 * time.Second)
	next, err := ParseMaintenanceRequest(marshalMaintenance(t, wire), wire.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	started, now := wire.IssuedAt, wire.IssuedAt.Add(time.Second)
	good := MaintenanceRefreshRecord{"HostMaintenanceRefreshV1", review.OperationID, wire.ApprovalSHA256, wire.AcquisitionSHA256, previous.SHA256(), next.SHA256(), previous.prior.SHA256(), next.prior.SHA256(), previous.request.LockGeneration, wire.LockGeneration, now}
	if !good.Matches(previous, next, started, now) {
		t.Fatal("valid refresh refused")
	}
	for i := 0; i < reflect.TypeOf(good).NumField(); i++ {
		field := reflect.TypeOf(good).Field(i)
		if field.Type.Kind() != reflect.String {
			continue
		}
		t.Run(field.Name, func(t *testing.T) {
			bad := good
			reflect.ValueOf(&bad).Elem().Field(i).SetString("foreign")
			if bad.Matches(previous, next, started, now) {
				t.Fatal("changed refresh binding accepted")
			}
		})
	}
	for _, at := range []time.Time{time.Time{}, started.Add(-time.Nanosecond), now.Add(time.Nanosecond), now.In(time.FixedZone("offset", 3600))} {
		bad := good
		bad.RecordedAt = at
		if bad.Matches(previous, next, started, now) {
			t.Fatal("invalid refresh time accepted", at)
		}
	}
	if good.Matches(previous, previous, started, now) || good.Matches(next, previous, started, now) ||
		good.Matches(previous, next, started, previous.request.ValidUntil) || good.Matches(ParsedMaintenanceRequest{}, next, started, now) {
		t.Fatal("discontinuous refresh accepted")
	}
}
