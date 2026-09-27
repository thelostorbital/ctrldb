// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
)

//go:embed identity_insert.py
var identityInsertProgram string
var errIdentityInsert = errors.New("keyless identity creation incomplete; preserve original records and investigate")

type provisionedIdentityBody struct {
	AccountID      string `json:"accountId"`
	ServiceAccount struct {
		DisplayName string `json:"displayName"`
		Description string `json:"description"`
	} `json:"serviceAccount"`
}
type sdkIdentityInsertTarget struct {
	Account    string          `json:"account"`
	Project    string          `json:"project"`
	ResourceID string          `json:"resourceId"`
	RequestID  string          `json:"requestId"`
	Body       json.RawMessage `json:"body"`
}

func (t sdkIdentityInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || (t.ResourceID != "host-identity" && t.ResourceID != "transfer-identity") {
		return false
	}
	var b provisionedIdentityBody
	if len(t.Body) > 16<<10 || decodeProviderJSON(t.Body, &b, false) != nil {
		return false
	}
	id, ok := iamServiceAccountID(b.AccountID + "@" + t.Project + ".iam.gserviceaccount.com")
	raw, err := json.Marshal(b)
	return ok && id == b.AccountID && err == nil && bytes.Equal(raw, t.Body) && b.ServiceAccount.DisplayName == "CtrlDB "+t.ResourceID && provisionedNetworkDescription.MatchString(b.ServiceAccount.Description)
}

type provisionedIdentityWire struct {
	IAMServiceAccountObservation
	DisplayName   string `json:"displayName"`
	Description   string `json:"description"`
	OAuthClientID string `json:"oauth2ClientId,omitempty"`
}

func parseProvisionedIdentity(raw []byte, t sdkIdentityInsertTarget) (provisionedIdentityWire, error) {
	var w provisionedIdentityWire
	var body provisionedIdentityBody
	if !t.valid() || len(raw) > 32<<10 || decodeNetworkProviderJSON(raw, &w) != nil || !backupAuditExactJSON(raw, "email name projectId uniqueId disabled etag displayName description oauth2ClientId") || json.Unmarshal(t.Body, &body) != nil {
		return w, errIdentityInsert
	}
	expected := body.AccountID + "@" + t.Project + ".iam.gserviceaccount.com"
	encoded, _ := json.Marshal(w.IAMServiceAccountObservation)
	if _, err := iamParseServiceAccount(encoded, t.Project, expected); err != nil || w.Disabled || w.DisplayName != body.ServiceAccount.DisplayName || w.Description != body.ServiceAccount.Description || (w.OAuthClientID != "" && !iamUniqueIDPattern.MatchString(w.OAuthClientID)) {
		return provisionedIdentityWire{}, errIdentityInsert
	}
	return w, nil
}
