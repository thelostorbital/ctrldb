// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"encoding/json"
	"errors"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

//go:embed instance_insert.py
var instanceInsertProgram string

var errInstanceInsert = errors.New("VM insertion outcome unknown; preserve original intent and investigate before retrying")

// Private transport only. A production caller must bind Body to its exact
// reviewed plan, prove dependency incarnations and current permissions, hold
// continuous ownership, and durably journal the request UUID before dispatch.
// The direct response is an operation, not VM creation or cleanup custody.
type sdkInstanceInsertTarget struct {
	Account    string          `json:"account"`
	Project    string          `json:"project"`
	Zone       string          `json:"zone"`
	RequestID  string          `json:"requestId"`
	Body       json.RawMessage `json:"body"`
	NetworkID  string          `json:"networkId,omitempty"`
	SubnetID   string          `json:"subnetId,omitempty"`
	BootDiskID string          `json:"bootDiskId,omitempty"`
	DataDiskID string          `json:"dataDiskId,omitempty"`
}

func (t sdkInstanceInsertTarget) valid() bool {
	if t.NetworkID != "" || t.SubnetID != "" || t.BootDiskID != "" || t.DataDiskID != "" {
		if !validNetworkID(t.NetworkID) || !validNetworkID(t.SubnetID) || !validNetworkID(t.BootDiskID) || !validNetworkID(t.DataDiskID) || t.BootDiskID == t.DataDiskID {
			return false
		}
	}

	return accountPattern.MatchString(t.Account) && iamProjectIDPattern.MatchString(t.Project) &&
		hostDiskZonePattern.MatchString(t.Zone) && diskInsertRequestID.MatchString(t.RequestID) &&
		provision.ValidateInstanceTransportBody(t.Project, t.Zone, t.Body)
}
