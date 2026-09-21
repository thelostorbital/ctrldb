// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDiskSubmissionBindsOriginalResponse(t *testing.T) {
	a, raw, _ := diskInsertionFixture(t)
	raw = strings.Replace(raw, `"id":"3001"`, `"kind":"compute#operation","progress":100,"id":"3001"`, 1)
	target := sdkDiskInsertTarget{Account: a.Account, Project: a.Request.Project, Zone: a.Request.Zone, RequestID: a.RequestID, Body: bytes.Clone(a.Request.Body)}
	for _, status := range []string{"PENDING", "RUNNING", "DONE"} {
		t.Run(status, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(raw), &fields); err != nil {
				t.Fatal(err)
			}
			fields["status"], _ = json.Marshal(status)
			if status != "DONE" {
				delete(fields, "endTime")
			}
			encoded, _ := json.Marshal(fields)
			s, err := parseDiskSubmission(encoded, target, a.DispatchedAt, fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			encoded[0] = '!'
			if !json.Valid(s.response) {
				t.Fatal("response aliased")
			}
			got, err := s.readbackAttempt(a.Request, a.Disk, fixedClock())
			if err != nil || got.OperationID != a.OperationID || got.OperationName != a.OperationName || got.Disk.ID != a.Disk.ID || got.RequestID != a.RequestID {
				t.Fatal("original response binding lost", err)
			}
			got.Request.Body[0] = '!'
			if !json.Valid(s.target.Body) || !json.Valid(a.Request.Body) {
				t.Fatal("request aliased")
			}
			wrong := a.Disk
			wrong.ID = "2999"
			if _, err = s.readbackAttempt(a.Request, wrong, fixedClock()); err == nil {
				t.Fatal("replacement disk accepted")
			}
			changed := a.Request
			changed.Zone = "us-central1-b"
			if _, err = s.readbackAttempt(changed, a.Disk, fixedClock()); err == nil {
				t.Fatal("changed request accepted")
			}
			if _, err = s.readbackAttempt(a.Request, a.Disk, fixedClock().Add(-time.Second)); err == nil {
				t.Fatal("backward clock accepted")
			}
		})
	}
	s, err := parseDiskSubmission([]byte(raw), target, a.DispatchedAt, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	target.Body[0] = '!'
	if !json.Valid(s.target.Body) {
		t.Fatal("target aliased")
	}
}

func TestDiskSubmissionRejectsAmbiguousOrForeignResponses(t *testing.T) {
	a, raw, _ := diskInsertionFixture(t)
	raw = strings.Replace(raw, `"id":"3001"`, `"kind":"compute#operation","progress":100,"id":"3001"`, 1)
	target := sdkDiskInsertTarget{Account: a.Account, Project: a.Request.Project, Zone: a.Request.Zone, RequestID: a.RequestID, Body: a.Request.Body}
	cases := map[string]string{
		"duplicate":        strings.Replace(raw, `"id":"3001"`, `"id":"3001","id":"3001"`, 1),
		"casing":           strings.Replace(raw, `"id":`, `"ID":`, 1),
		"unknown":          strings.Replace(raw, `"id":`, `"other":true,"id":`, 1),
		"null":             strings.Replace(raw, `"id":"3001"`, `"id":null`, 1),
		"missing target":   strings.Replace(raw, `"targetId":"2001"`, `"targetId":""`, 1),
		"foreign project":  strings.Replace(raw, "example-project", "foreign-project", 1),
		"foreign account":  strings.Replace(raw, a.Account, "other@example.invalid", 1),
		"foreign request":  strings.Replace(raw, a.RequestID, "22222222-2222-4333-8444-555555555555", 1),
		"leading zero":     strings.Replace(raw, `"id":"3001"`, `"id":"03001"`, 1),
		"delete":           strings.Replace(raw, `"operationType":"insert"`, `"operationType":"delete"`, 1),
		"error":            strings.Replace(raw, `"id":`, `"error":{},"id":`, 1),
		"http error":       strings.Replace(raw, `"id":`, `"httpErrorStatusCode":403,"id":`, 1),
		"diagnostic":       strings.Replace(raw, `"id":`, `"httpErrorMessage":"SYNTHETIC_SECRET_VALUE","id":`, 1),
		"future":           strings.Replace(raw, a.DispatchedAt.Add(time.Second).Format(time.RFC3339Nano), fixedClock().Add(time.Second).Format(time.RFC3339Nano), 1),
		"before dispatch":  strings.Replace(raw, a.DispatchedAt.Add(time.Second).Format(time.RFC3339Nano), a.DispatchedAt.Add(-time.Second).Format(time.RFC3339Nano), 1),
		"unknown status":   strings.Replace(raw, `"status":"DONE"`, `"status":"UNKNOWN"`, 1),
		"pending with end": strings.Replace(raw, `"status":"DONE"`, `"status":"PENDING"`, 1),
		"progress":         strings.Replace(raw, `"progress":100`, `"progress":101`, 1),
		"trailing":         raw + "{}",
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			s, err := parseDiskSubmission([]byte(bad), target, a.DispatchedAt, fixedClock())
			if err == nil || len(s.response) != 0 {
				t.Fatal("invalid submission accepted")
			}
			if strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("provider diagnostic leaked")
			}
		})
	}
	for _, when := range []time.Time{{}, fixedClock().Add(time.Second)} {
		if _, err := parseDiskSubmission([]byte(raw), target, when, fixedClock()); err == nil {
			t.Fatal("invalid dispatch time")
		}
	}
	if _, err := (diskSubmission{}).readbackAttempt(a.Request, a.Disk, fixedClock()); err == nil {
		t.Fatal("zero submission accepted")
	}
}
