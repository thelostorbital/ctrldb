// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	_ "embed"
	"errors"
)

//go:embed disk_resize.py
var diskResizeProgram string

var errDiskResize = errors.New("disk resize refused or outcome unknown; preserve intent and investigate; do not retry")

// sdkDiskResizeTarget is private transport input, not approval or custody.
// OldSizeGiB is a required caller-side precondition; the API does not enforce
// it. The approved controller must freshly verify that size and the original
// attachment while holding continuous ownership, and persist intent first.
// A numeric-selector refusal must stop; there is no name-based fallback.
type sdkDiskResizeTarget struct {
	Account    string `json:"account"`
	Project    string `json:"project"`
	Zone       string `json:"zone"`
	DiskID     string `json:"diskId"`
	DiskName   string `json:"diskName"`
	RequestID  string `json:"requestId"`
	OldSizeGiB int64  `json:"oldSizeGiB"`
	NewSizeGiB int64  `json:"newSizeGiB"`
}

func (t sdkDiskResizeTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && iamProjectIDPattern.MatchString(t.Project) && hostDiskZonePattern.MatchString(t.Zone) && validNetworkID(t.DiskID) && networkNamePattern.MatchString(t.DiskName) && diskInsertRequestID.MatchString(t.RequestID) && t.OldSizeGiB >= 1 && t.NewSizeGiB > t.OldSizeGiB && t.NewSizeGiB <= 65536
}
