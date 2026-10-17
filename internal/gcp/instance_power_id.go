// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"errors"
)

//go:embed instance_power_id.py
var instancePowerIDProgram string

var errInstancePowerID = errors.New("numeric VM power change outcome unknown; preserve the original response and investigate before retrying")

// sdkInstancePowerIDTarget is private transport input, not maintenance
// authority. A caller must hold the approved owner, prove this exact numeric
// incarnation is the original deployment VM, verify recovery and a clean host
// stop (for "stop"), journal intent before dispatch, and verify the returned
// operation and the resulting provider state.
type sdkInstancePowerIDTarget struct {
	Account    string `json:"account"`
	Project    string `json:"project"`
	Zone       string `json:"zone"`
	InstanceID string `json:"instanceId"`
	RequestID  string `json:"requestId"`
	Action     string `json:"action"`
}

func (target sdkInstancePowerIDTarget) valid() bool {
	return accountPattern.MatchString(target.Account) &&
		iamProjectIDPattern.MatchString(target.Project) &&
		hostDiskZonePattern.MatchString(target.Zone) &&
		validNetworkID(target.InstanceID) &&
		diskInsertRequestID.MatchString(target.RequestID) &&
		(target.Action == "stop" || target.Action == "start")
}
