// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"errors"
)

//go:embed instance_delete_id.py
var instanceDeleteIDProgram string

var errInstanceDeleteID = errors.New("numeric VM deletion outcome unknown; preserve the original response and investigate before retrying")

// sdkInstanceDeleteIDTarget is private transport input, not cleanup authority.
// A caller must prove this exact numeric incarnation was created by its own
// operation, revalidate dependencies, retain exclusive custody, journal intent
// before dispatch, and verify the returned operation and final absence.
type sdkInstanceDeleteIDTarget struct {
	Account    string `json:"account"`
	Project    string `json:"project"`
	Zone       string `json:"zone"`
	InstanceID string `json:"instanceId"`
	RequestID  string `json:"requestId"`
}

func (target sdkInstanceDeleteIDTarget) valid() bool {
	return accountPattern.MatchString(target.Account) &&
		iamProjectIDPattern.MatchString(target.Project) &&
		hostDiskZonePattern.MatchString(target.Zone) &&
		validNetworkID(target.InstanceID) &&
		diskInsertRequestID.MatchString(target.RequestID)
}
