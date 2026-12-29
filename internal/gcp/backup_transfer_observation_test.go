// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBackupTransferJobRejectsReplacementAndDrift(t *testing.T) {
	p, err := RenderBackupTransfer(backupTransferFixture(t), "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	now := created.Add(time.Minute)
	for _, fault := range []string{"none", "omitted false", "equivalent timestamp", "replacement", "future", "backwards", "missing time", "destination", "source delete", "identity", "enabled", "unknown", "wrong case", "duplicate", "null", "trailing", "native schedule", "deleted", "bad operation", "operation"} {
		t.Run(fault, func(t *testing.T) {
			var w map[string]any
			if json.Unmarshal(p.JobJSON(), &w) != nil {
				t.Fatal("fixture")
			}
			w["creationTime"], w["lastModificationTime"] = created.Format(time.RFC3339Nano), created.Add(time.Second).Format(time.RFC3339Nano)
			spec := w["transferSpec"].(map[string]any)
			switch fault {
			case "omitted false":
				delete(spec["transferOptions"].(map[string]any), "deleteObjectsFromSourceAfterTransfer")
			case "equivalent timestamp":
				w["creationTime"] = "2026-09-18T01:00:00+01:00"
			case "replacement":
				w["creationTime"] = created.Add(time.Second).Format(time.RFC3339Nano)
			case "future":
				w["lastModificationTime"] = now.Add(time.Second).Format(time.RFC3339Nano)
			case "backwards":
				w["lastModificationTime"] = created.Add(-time.Second).Format(time.RFC3339Nano)
			case "missing time":
				delete(w, "lastModificationTime")
			case "destination":
				spec["gcsDataSink"].(map[string]any)["bucketName"] = "foreign-example-bucket"
			case "source delete":
				spec["transferOptions"].(map[string]any)["deleteObjectsFromSourceAfterTransfer"] = true
			case "identity":
				w["serviceAccount"] = "323456789012345678901"
			case "enabled":
				w["status"] = "ENABLED"
			case "unknown":
				w["unexpected"] = true
			case "wrong case":
				w["Name"] = w["name"]
				delete(w, "name")
			case "null":
				w["latestOperationName"] = nil
			case "native schedule":
				w["schedule"] = map[string]any{}
			case "deleted":
				w["deletionTime"] = created.Format(time.RFC3339Nano)
			case "bad operation":
				w["latestOperationName"] = "transferOperations/../foreign"
			case "operation":
				w["latestOperationName"] = "transferOperations/synthetic-operation"
			}
			raw, err := json.Marshal(w)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate" {
				raw = append([]byte(`{"name":"foreign",`), raw[1:]...)
			}
			if fault == "trailing" {
				raw = append(raw, []byte(`{}`)...)
			}
			got, err := p.CompareJob(raw, created, now, "DISABLED")
			valid := fault == "none" || fault == "omitted false" || fault == "equivalent timestamp" || fault == "operation"
			if (err == nil) != valid {
				t.Fatal("comparison mismatch", err)
			}
			if !valid && got != (BackupTransferJobObservation{}) {
				t.Fatal("partial evidence")
			}
			if valid && (got.BindingSHA256 != p.BindingSHA256() || got.CreatedAt != created || got.ObservedAt != now || got.SHA256 == "") {
				t.Fatal("missing binding")
			}
			if fault == "operation" && got.LatestOperationName != "transferOperations/synthetic-operation" {
				t.Fatal("lost operation identity")
			}
		})
	}
}

func TestBackupTransferJobRequiresOriginalReceiptAndExplicitStatus(t *testing.T) {
	p, err := RenderBackupTransfer(backupTransferFixture(t), "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	for _, status := range []string{"", "DELETED", "STATUS_UNSPECIFIED"} {
		if _, err := p.CompareJob(p.JobJSON(), now, now, status); err == nil {
			t.Fatal("invalid expected state")
		}
	}
	if _, err := p.CompareJob(p.JobJSON(), time.Time{}, now, "DISABLED"); err == nil {
		t.Fatal("missing receipt")
	}
	if _, err := (BackupTransferPlan{}).CompareJob(p.JobJSON(), now, now, "DISABLED"); err == nil {
		t.Fatal("zero plan")
	}
}
