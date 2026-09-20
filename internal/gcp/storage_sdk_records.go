// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import "strings"

type sdkRecordReadTarget struct {
	Account string `json:"account"`
	Project string `json:"project"`
	Bucket  string `json:"bucket"`
	Object  string `json:"object"`
	Prefix  string `json:"prefix"`
	Mode    string `json:"mode"`
}

func (target sdkRecordReadTarget) valid() bool {
	if !accountPattern.MatchString(target.Account) || !runProjectPattern.MatchString(target.Project) || !storageBucketNamePattern.MatchString(target.Bucket) {
		return false
	}
	switch target.Mode {
	case "get":
		return target.Prefix == "" && storageObjectNamePattern.MatchString(target.Object)
	case "list":
		return target.Object == "" && storageObjectNamePattern.MatchString(target.Prefix) && strings.HasSuffix(target.Prefix, "/")
	}
	return false
}

func isSDKRecordRead(args []string) bool {
	return len(args) >= 3 && equalStrings(args[:3], []string{"storage", "objects", "list"})
}

func parseSDKRecordReadTarget(args []string) (sdkRecordReadTarget, error) {
	invalid := storageError(StorageFailureInvalid, "SDK record read target")
	if (len(args) != 9 && len(args) != 10) || !isSDKRecordRead(args) || !strings.HasPrefix(args[3], "gs://") {
		return sdkRecordReadTarget{}, invalid
	}
	values := map[string]string{}
	for _, arg := range args[4:] {
		key, value, _ := strings.Cut(arg, "=")
		if _, duplicate := values[key]; duplicate {
			return sdkRecordReadTarget{}, invalid
		}
		values[key] = value
	}
	if quiet, ok := values["--quiet"]; !ok || quiet != "" || values["--verbosity"] != "error" {
		return sdkRecordReadTarget{}, invalid
	}
	target := sdkRecordReadTarget{Account: values["--account"], Project: values["--project"]}
	target.Bucket, target.Object, _ = strings.Cut(strings.TrimPrefix(args[3], "gs://"), "/")
	switch values["--format"] {
	case objectDescribeProjection:
		target.Mode = "get"
	case objectNameProjection:
		target.Mode = "list"
		filter := values["--filter"]
		if !strings.HasPrefix(filter, "name~^") {
			return sdkRecordReadTarget{}, invalid
		}
		target.Prefix = strings.TrimPrefix(filter, "name~^")
		delete(values, "--filter")
	default:
		return sdkRecordReadTarget{}, invalid
	}
	for _, key := range []string{"--quiet", "--verbosity", "--account", "--project", "--format"} {
		delete(values, key)
	}
	if len(values) != 0 || !target.valid() {
		return sdkRecordReadTarget{}, invalid
	}
	return target, nil
}
