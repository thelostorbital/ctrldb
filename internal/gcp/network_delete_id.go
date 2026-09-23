// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"errors"
)

//go:embed network_delete_id.py
var networkDeleteIDProgram string

var errNetworkDeleteID = errors.New("numeric network deletion outcome unknown; preserve the original response and investigate before retrying")

// sdkNetworkDeleteIDTarget is private transport input, not cleanup authority.
// The caller must prove this numeric incarnation was created by the current
// operation, revalidate its identity and dependencies, hold exclusive custody,
// journal intent before dispatch and verify the original returned operation.
// A resource name is never accepted as a deletion selector.
type sdkNetworkDeleteIDTarget struct {
	Account   string `json:"account"`
	Project   string `json:"project"`
	NetworkID string `json:"networkId"`
	RequestID string `json:"requestId"`
}

func (target sdkNetworkDeleteIDTarget) valid() bool {
	return accountPattern.MatchString(target.Account) &&
		iamProjectIDPattern.MatchString(target.Project) &&
		validNetworkID(target.NetworkID) &&
		diskInsertRequestID.MatchString(target.RequestID)
}
