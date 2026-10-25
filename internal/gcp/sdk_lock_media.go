// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/control"
)

//go:embed sdk_lock_media.py
var sdkLockMediaProgram string

// Only the exact generation-pinned control-lock read can use this bounded
// SDK download. Other storage data commands retain their process boundary.
// Callers still bracket these bytes with metadata and verify their checksum.
type sdkLockMediaTarget struct {
	Account    string `json:"account"`
	Project    string `json:"project"`
	Bucket     string `json:"bucket"`
	Object     string `json:"object"`
	Generation string `json:"generation"`
}

func parseSDKLockMediaTarget(args []string) (sdkLockMediaTarget, bool) {
	var t sdkLockMediaTarget
	if len(args) != 7 || args[0] != "storage" || args[1] != "cat" || !strings.HasPrefix(args[2], "gs://") || !strings.HasPrefix(args[3], "--account=") || !strings.HasPrefix(args[4], "--project=") || args[5] != "--quiet" || args[6] != "--verbosity=error" {
		return t, false
	}
	t.Account, t.Project = strings.TrimPrefix(args[3], "--account="), strings.TrimPrefix(args[4], "--project=")
	var path string
	t.Bucket, path, _ = strings.Cut(strings.TrimPrefix(args[2], "gs://"), "/")
	t.Object, t.Generation, _ = strings.Cut(path, "#")
	env := strings.TrimSuffix(strings.TrimPrefix(t.Object, "locks/"), ".json")
	name, err := control.LockObjectName(env)
	generation, parseErr := strconv.ParseInt(t.Generation, 10, 64)
	if err != nil || name.String() != t.Object || parseErr != nil || generation <= 0 || strconv.FormatInt(generation, 10) != t.Generation || !accountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) || !storageBucketNamePattern.MatchString(t.Bucket) {
		return sdkLockMediaTarget{}, false
	}
	return t, true
}
