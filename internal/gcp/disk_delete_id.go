// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"errors"
)

//go:embed disk_delete_id.py
var diskDeleteIDProgram string

var errDiskDeleteID = errors.New("numeric disk deletion outcome unknown; preserve the original response and investigate before retrying")

// sdkDiskDeleteIDTarget is private transport input, not cleanup authority.
// The caller must prove creation custody of this numeric disk incarnation,
// revalidate attachments and holds, journal intent before dispatch, and verify
// the original operation and final absence. No name-based fallback is allowed.
type sdkDiskDeleteIDTarget struct {
	Account   string `json:"account"`
	Project   string `json:"project"`
	Zone      string `json:"zone"`
	DiskID    string `json:"diskId"`
	DiskName  string `json:"diskName"`
	RequestID string `json:"requestId"`
}

func (target sdkDiskDeleteIDTarget) valid() bool {
	return accountPattern.MatchString(target.Account) &&
		iamProjectIDPattern.MatchString(target.Project) &&
		hostDiskZonePattern.MatchString(target.Zone) &&
		validNetworkID(target.DiskID) &&
		networkNamePattern.MatchString(target.DiskName) &&
		diskInsertRequestID.MatchString(target.RequestID)
}
