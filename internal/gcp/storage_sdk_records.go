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
