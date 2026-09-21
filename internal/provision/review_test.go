// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSavedDeploymentReviewRoundTripAndExpiry(t *testing.T) {
	request, _ := requestFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	data := original.JSON()
	parsed, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	data[0] = '!'
	for _, test := range []struct {
		at    time.Time
		state string
	}{
		{request.Now.Add(-time.Nanosecond), "not-yet-valid"},
		{request.Now, "current"},
		{request.Now.Add(request.Configuration.PlanValidity()).Add(-time.Nanosecond), "current"},
		{request.Now.Add(request.Configuration.PlanValidity()), "expired"},
	} {
		review, err := parsed.Review(test.at)
		if err != nil || review.Validity != test.state || review.ApprovalReady || !bytes.Equal(review.Plan, original.JSON()) {
			t.Fatal("wrong review state", review.Validity, err)
		}
		review.Plan[0] = '!'
		review.Resources[0].Name = "replacement"
		review.Steps[1].After[0] = "replacement"
		review.Blockers[0] = "replacement"
	}
	if _, err := parsed.Review(time.Time{}); err == nil {
		t.Fatal("missing inspection clock accepted")
	}
	if _, err := (Plan{}).Review(request.Now); err == nil {
		t.Fatal("zero plan inspected")
	}
}

func rehashReview(t *testing.T, w planWire) []byte {
	t.Helper()
	w.DocumentSHA256 = ""
	data, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	w.DocumentSHA256 = hex.EncodeToString(hash[:])
	data, err = json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSavedDeploymentReviewRejectsRehashedUnsupportedChanges(t *testing.T) {
	request, _ := requestFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"workflow", "schema", "project", "environment", "account", "manifest hash", "inventory", "resource", "parent", "step", "order", "blockers", "executable", "storage", "time reversed", "long validity", "zero creation"} {
		t.Run(fault, func(t *testing.T) {
			var w planWire
			if json.Unmarshal(original.JSON(), &w) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "workflow":
				w.WorkflowID = "WF-TEST-01"
			case "schema":
				w.Schema = "ProvisioningPlanV3"
			case "project":
				w.Project = "other-project"
			case "environment":
				w.Environment = "other"
			case "account":
				w.Account = "operator\n@example.invalid"
			case "manifest hash":
				w.ManifestSHA256 = strings.Repeat("f", 64)
			case "inventory":
				w.InventoryRevision = "unknown"
			case "resource":
				w.Resources[0].Name = "other-bucket"
			case "parent":
				w.Resources[4].ParentID = "other-network"
			case "step":
				w.Steps[0].Action = "skip"
			case "order":
				w.Steps[0], w.Steps[1] = w.Steps[1], w.Steps[0]
			case "blockers":
				w.Blockers = []string{}
			case "executable":
				w.MutationReady = true
			case "storage":
				w.PBMStorage = json.RawMessage(`{"storage":{"type":"filesystem"}}`)
			case "time reversed":
				w.ExpiresAt = w.CreatedAt
			case "long validity":
				w.ExpiresAt = w.CreatedAt.Add(2 * time.Hour)
			case "zero creation":
				w.CreatedAt = time.Time{}
			}
			got, err := Parse(rehashReview(t, w))
			if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsupported rehashed document accepted")
			}
		})
	}
}

func TestSavedDeploymentReviewRejectsAmbiguousOrCorruptEncoding(t *testing.T) {
	request, _ := requestFixture(t)
	original, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	data := original.JSON()
	for _, malformed := range [][]byte{
		nil, []byte(`null`), append(bytes.Clone(data), '\n'),
		append(bytes.Clone(data), []byte(`{}`)...),
		append([]byte(`{"workflowId":"WF-TEST-01",`), data[1:]...),
		append([]byte(`{"unknown":true,`), data[1:]...),
		bytes.Replace(data, []byte(`"workflowId"`), []byte(`"WorkflowId"`), 1),
		bytes.Replace(data, []byte(`"mutationReady":false`), []byte(`"mutationReady":null`), 1),
		bytes.Replace(data, []byte(`"manifestSha256":"`), []byte(`"manifestSha256":"f`), 1),
		bytes.Repeat([]byte(" "), MaxPlanBytes+1),
	} {
		if got, err := Parse(malformed); err == nil || len(got.JSON()) != 0 {
			t.Fatal("ambiguous or corrupt plan accepted")
		}
	}
}
