// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostlock

import (
	"regexp"
	"strconv"
	"time"
)

// Target is the original control-storage identity signed into a host grant.
// Names alone never establish custody. This value permits no cloud mutation.
type Target struct {
	Project          string    `json:"project"`
	ProjectNumber    string    `json:"projectNumber"`
	Environment      string    `json:"environment"`
	Bucket           string    `json:"bucket"`
	BucketGeneration string    `json:"bucketGeneration"`
	BucketCreatedAt  time.Time `json:"bucketCreatedAt"`
}

var projectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
var bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$`)

func canonicalNumber(s string) bool {
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

func (t Target) Valid() bool {
	return projectPattern.MatchString(t.Project) && canonicalNumber(t.ProjectNumber) && environmentPattern.MatchString(t.Environment) && bucketPattern.MatchString(t.Bucket) && canonicalNumber(t.BucketGeneration) && !t.BucketCreatedAt.IsZero() && t.BucketCreatedAt.Location() == time.UTC
}

func (t Target) ObjectName() string {
	if !t.Valid() {
		return ""
	}
	return "locks/" + t.Environment + ".json"
}
