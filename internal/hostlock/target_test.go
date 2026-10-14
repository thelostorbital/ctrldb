// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostlock_test

import (
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

func TestHostLockTargetRequiresOriginalIdentity(t *testing.T) {
	original := hostlock.Target{Project: "example-project", ProjectNumber: "123456789", Environment: "example", Bucket: "example-control", BucketGeneration: "987654321", BucketCreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	name, err := control.LockObjectName(original.Environment)
	if err != nil || !original.Valid() || original.ObjectName() != name.String() {
		t.Fatal("host and controller disagree on lock target", err)
	}
	for _, fault := range []string{"project", "project-number", "leading-zero-number", "environment", "bucket", "generation", "leading-zero-generation", "overflow", "created", "non-UTC"} {
		t.Run(fault, func(t *testing.T) {
			target := original
			switch fault {
			case "project":
				target.Project = "other/project"
			case "project-number":
				target.ProjectNumber = "0"
			case "leading-zero-number":
				target.ProjectNumber = "0123456789"
			case "environment":
				target.Environment = "../example"
			case "bucket":
				target.Bucket = "gs://example-control"
			case "generation":
				target.BucketGeneration = "0"
			case "leading-zero-generation":
				target.BucketGeneration = "0987654321"
			case "overflow":
				target.BucketGeneration = "18446744073709551616"
			case "created":
				target.BucketCreatedAt = time.Time{}
			case "non-UTC":
				target.BucketCreatedAt = target.BucketCreatedAt.In(time.FixedZone("offset", 3600))
			}
			if target.Valid() || target.ObjectName() != "" {
				t.Fatal("invalid control target produced object name")
			}
		})
	}
}
