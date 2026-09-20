// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/control"
)

type sdkBucketRetentionTarget struct {
	Account        string `json:"account"`
	Project        string `json:"project"`
	Name           string `json:"name"`
	Action         string `json:"action"`
	Metageneration int64  `json:"metageneration"`
	Seconds        int64  `json:"seconds"`
}

func (target sdkBucketRetentionTarget) valid() bool {
	return accountPattern.MatchString(target.Account) && runProjectPattern.MatchString(target.Project) && storageBucketNamePattern.MatchString(target.Name) && target.Metageneration > 0 &&
		((target.Action == "configure" && target.Seconds == control.AuditRetentionSeconds) || (target.Action == "lock" && target.Seconds == 0))
}

func isSDKRetentionRequest(args []string) bool {
	if len(args) < 3 || !equalStrings(args[:3], []string{"storage", "buckets", "update"}) {
		return false
	}
	for _, arg := range args[3:] {
		if strings.HasPrefix(arg, "--retention-period") || strings.HasPrefix(arg, "--lock-retention-period") {
			return true
		}
	}
	return false
}

func parseSDKRetentionTarget(args []string) (sdkBucketRetentionTarget, error) {
	invalid := storageError(StorageFailureInvalid, "SDK bucket retention target")
	if len(args) != 10 || !isSDKRetentionRequest(args) || !strings.HasPrefix(args[3], "gs://") {
		return sdkBucketRetentionTarget{}, invalid
	}
	values := make(map[string]string)
	for _, arg := range args[4:] {
		key, value, _ := strings.Cut(arg, "=")
		if _, ok := values[key]; ok {
			return sdkBucketRetentionTarget{}, invalid
		}
		values[key] = value
	}
	quiet, ok := values["--quiet"]
	if !ok || quiet != "" || values["--verbosity"] != "error" {
		return sdkBucketRetentionTarget{}, invalid
	}
	target := sdkBucketRetentionTarget{Account: values["--account"], Project: values["--project"], Name: strings.TrimPrefix(args[3], "gs://")}
	meta := values["--if-metageneration-match"]
	var err error
	target.Metageneration, err = strconv.ParseInt(meta, 10, 64)
	if err != nil || strconv.FormatInt(target.Metageneration, 10) != meta {
		return sdkBucketRetentionTarget{}, invalid
	}
	for _, key := range []string{"--quiet", "--verbosity", "--account", "--project", "--if-metageneration-match"} {
		delete(values, key)
	}
	if value, ok := values["--retention-period"]; ok && value == strconv.FormatInt(control.AuditRetentionSeconds, 10)+"s" {
		target.Action = "configure"
		target.Seconds = control.AuditRetentionSeconds
		delete(values, "--retention-period")
	}
	if value, ok := values["--lock-retention-period"]; ok && value == "" && target.Action == "" {
		target.Action = "lock"
		delete(values, "--lock-retention-period")
	}
	if len(values) != 0 || !target.valid() {
		return sdkBucketRetentionTarget{}, invalid
	}
	return target, nil
}
