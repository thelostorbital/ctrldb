// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"regexp"
)

//go:embed network_insert.py
var networkInsertProgram string
var errNetworkInsert = errors.New("network insertion outcome unknown; preserve original intent and investigate before retrying")

// Private transport data, never approval or cleanup authority. Production
// admission must bind this body and project to its reviewed plan, prove fresh
// permissions/absence, hold ownership, and persist intent before dispatch.
// https://docs.cloud.google.com/compute/docs/reference/rest/v1/networks/insert
type sdkNetworkInsertTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	RequestID string          `json:"requestId"`
	Body      json.RawMessage `json:"body"`
}

var provisionedNetworkDescription = regexp.MustCompile(`^ctrldb-provision/v1 review=[a-f0-9]{64}$`)

type provisionedNetworkBody struct {
	Description           string `json:"description,omitempty"`
	Name                  string `json:"name"`
	AutoCreateSubnetworks bool   `json:"autoCreateSubnetworks"`
	RoutingConfig         struct {
		RoutingMode string `json:"routingMode"`
	} `json:"routingConfig"`
	MTU int `json:"mtu"`
}

func (t sdkNetworkInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || len(t.Body) > 16<<10 {
		return false
	}
	var body provisionedNetworkBody
	if decodeProviderJSON(t.Body, &body, false) != nil {
		return false
	}
	encoded, err := json.Marshal(body)
	return err == nil && (body.Description == "" || provisionedNetworkDescription.MatchString(body.Description)) && bytes.Equal(encoded, t.Body) && networkNamePattern.MatchString(body.Name) && !body.AutoCreateSubnetworks && body.RoutingConfig.RoutingMode == "REGIONAL" && body.MTU == 1460
}
