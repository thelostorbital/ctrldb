// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"errors"
)

//go:embed subnet_delete_id.py
var subnetDeleteIDProgram string

var errSubnetDeleteID = errors.New("numeric subnet deletion outcome unknown; preserve the original response and investigate before retrying")

// sdkSubnetDeleteIDTarget is private transport input, never cleanup authority.
// The caller must prove creation custody of this numeric incarnation, recheck
// its parent and dependencies, journal intent, and verify the original operation
// and complete absence. A resource name is not a provider deletion selector.
type sdkSubnetDeleteIDTarget struct {
	Account    string `json:"account"`
	Project    string `json:"project"`
	Region     string `json:"region"`
	SubnetID   string `json:"subnetId"`
	SubnetName string `json:"subnetName"`
	RequestID  string `json:"requestId"`
}

func (target sdkSubnetDeleteIDTarget) valid() bool {
	return accountPattern.MatchString(target.Account) &&
		iamProjectIDPattern.MatchString(target.Project) &&
		networkRegionPattern.MatchString(target.Region) &&
		validNetworkID(target.SubnetID) &&
		networkNamePattern.MatchString(target.SubnetName) &&
		diskInsertRequestID.MatchString(target.RequestID)
}
