// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func teardownReviewFixture() TeardownReview {
	at := time.Date(2026, 10, 7, 3, 0, 0, 0, time.UTC)
	return TeardownReview{
		Schema: "TeardownReviewV1", Class: "disposable", Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789012",
		Environment: "disposable-test", ApplyOperationID: "op-apply-0001", OperationID: "op-teardown-0001", CreatedAt: at, ValidUntil: at.Add(TeardownReviewValidity),
		Resources: []TeardownResource{
			{Kind: "compute-firewall-application", Step: "application-firewall", Name: "ctrldb-test-app", ID: "111"},
			{Kind: "compute-instance", Step: "instance", Name: "projects/example-project/zones/asia-south1-a/instances/ctrldb-test", ID: "222", Created: "2026-10-07T02:00:00Z"},
			{Kind: "compute-network", Step: "network", Name: "ctrldb-test-vpc", ID: "333"},
		},
		Retained: []TeardownRetained{{Name: "example-project-ctrldb-control", Reason: "permanent control storage"}},
	}
}

func TestTeardownReviewRoundTripsCanonicalOrderedInventory(t *testing.T) {
	r := teardownReviewFixture()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseTeardownReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := parsed.SHA256()
	if err != nil || len(sum) != 64 || !parsed.ValidAt(r.CreatedAt) || parsed.ValidAt(r.ValidUntil) || parsed.ValidAt(r.CreatedAt.Add(-time.Second)) {
		t.Fatal("review identity or validity")
	}
}

func TestTeardownReviewRefusesUnsupportedOrUnsafeInventories(t *testing.T) {
	cases := map[string]func(*TeardownReview){
		"production class":     func(r *TeardownReview) { r.Class = "production" },
		"same operation":       func(r *TeardownReview) { r.OperationID = r.ApplyOperationID },
		"long validity":        func(r *TeardownReview) { r.ValidUntil = r.CreatedAt.Add(TeardownReviewValidity + time.Second) },
		"empty inventory":      func(r *TeardownReview) { r.Resources = nil },
		"nil retained":         func(r *TeardownReview) { r.Retained = nil },
		"unsupported kind":     func(r *TeardownReview) { r.Resources[1].Kind = "control-bucket" },
		"dependency order":     func(r *TeardownReview) { r.Resources[0], r.Resources[2] = r.Resources[2], r.Resources[0] },
		"missing identity":     func(r *TeardownReview) { r.Resources[1].ID = "" },
		"duplicate":            func(r *TeardownReview) { r.Resources[2] = r.Resources[1] },
		"bad project number":   func(r *TeardownReview) { r.ProjectNumber = "example" },
		"incomplete retention": func(r *TeardownReview) { r.Retained[0].Reason = "" },
	}
	for name, mutate := range cases {
		r := teardownReviewFixture()
		mutate(&r)
		raw, _ := json.Marshal(r)
		if _, err := ParseTeardownReview(raw); !errors.Is(err, ErrPlanRejected) {
			t.Fatal(name, err)
		}
	}
	raw, _ := json.Marshal(teardownReviewFixture())
	for name, tampered := range map[string][]byte{
		"whitespace":    append([]byte(" "), raw...),
		"unknown field": []byte(strings.Replace(string(raw), `"schema"`, `"extra":1,"schema"`, 1)),
		"trailing":      append(append([]byte(nil), raw...), []byte(`{}`)...),
	} {
		if _, err := ParseTeardownReview(tampered); err == nil {
			t.Fatal(name)
		}
	}
}
