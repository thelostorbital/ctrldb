// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

//go:embed address_insert.py
var addressInsertProgram string
var errAddressInsert = errors.New("private address operation incomplete; preserve original records and investigate before retrying")

type sdkAddressInsertTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	Region    string          `json:"region"`
	RequestID string          `json:"requestId"`
	SubnetID  string          `json:"subnetId"`
	Body      json.RawMessage `json:"body"`
}
type provisionedAddressBody struct {
	Description string `json:"description,omitempty"`
	Name        string `json:"name"`
	Address     string `json:"address"`
	AddressType string `json:"addressType"`
	Subnetwork  string `json:"subnetwork"`
	Purpose     string `json:"purpose"`
}

func (t sdkAddressInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !networkRegionPattern.MatchString(t.Region) || !diskInsertRequestID.MatchString(t.RequestID) || !validNetworkID(t.SubnetID) || len(t.Body) > 16<<10 {
		return false
	}
	var body provisionedAddressBody
	if decodeProviderJSON(t.Body, &body, false) != nil {
		return false
	}
	raw, err := json.Marshal(body)
	name := strings.TrimPrefix(body.Subnetwork, "projects/"+t.Project+"/regions/"+t.Region+"/subnetworks/")
	ip, ipErr := netip.ParseAddr(body.Address)
	return err == nil && bytes.Equal(raw, t.Body) && provisionedNetworkDescription.MatchString(body.Description) && networkNamePattern.MatchString(body.Name) && name != body.Subnetwork && networkNamePattern.MatchString(name) && ipErr == nil && ip.Is4() && ip.IsPrivate() && ip.String() == body.Address && body.AddressType == "INTERNAL" && body.Purpose == "GCE_ENDPOINT"
}
