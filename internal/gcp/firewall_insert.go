// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

//go:embed firewall_insert.py
var firewallInsertProgram string
var errFirewallInsert = errors.New("administrative firewall operation incomplete; preserve original records and investigate before retrying")

type sdkFirewallInsertTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	RequestID string          `json:"requestId"`
	NetworkID string          `json:"networkId"`
	Body      json.RawMessage `json:"body"`
}
type provisionedFirewallAllow struct {
	Protocol string   `json:"IPProtocol"`
	Ports    []string `json:"ports"`
}
type provisionedFirewallLog struct {
	Enable   bool   `json:"enable"`
	Metadata string `json:"metadata,omitempty"`
}
type provisionedFirewallBody struct {
	Description           string                     `json:"description,omitempty"`
	Name                  string                     `json:"name"`
	Network               string                     `json:"network"`
	Direction             string                     `json:"direction"`
	Priority              int                        `json:"priority"`
	Disabled              bool                       `json:"disabled"`
	SourceRanges          []string                   `json:"sourceRanges"`
	TargetServiceAccounts []string                   `json:"targetServiceAccounts"`
	Allowed               []provisionedFirewallAllow `json:"allowed"`
	LogConfig             provisionedFirewallLog     `json:"logConfig"`
}

func (t sdkFirewallInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || !validNetworkID(t.NetworkID) || len(t.Body) > 16<<10 {
		return false
	}
	var b provisionedFirewallBody
	if decodeProviderJSON(t.Body, &b, false) != nil {
		return false
	}
	canonical, err := json.Marshal(b)
	network := strings.TrimPrefix(b.Network, "projects/"+t.Project+"/global/networks/")
	if err != nil || !bytes.Equal(canonical, t.Body) || !networkNamePattern.MatchString(b.Name) || network == b.Network || !networkNamePattern.MatchString(network) || !provisionedNetworkDescription.MatchString(b.Description) || b.Direction != "INGRESS" || b.Priority != 1000 || b.Disabled || len(b.SourceRanges) != 1 || b.SourceRanges[0] != "35.235.240.0/20" || len(b.TargetServiceAccounts) != 1 || len(b.Allowed) != 1 || b.Allowed[0].Protocol != "tcp" || len(b.Allowed[0].Ports) != 1 || b.Allowed[0].Ports[0] != "22" || !b.LogConfig.Enable || b.LogConfig.Metadata != "" {
		return false
	}
	suffix := "@" + t.Project + ".iam.gserviceaccount.com"
	account := strings.TrimSuffix(b.TargetServiceAccounts[0], suffix)
	id, ok := iamServiceAccountID(b.TargetServiceAccounts[0])
	return account != b.TargetServiceAccounts[0] && ok && id == account
}

type provisionedFirewallWire struct {
	provisionedFirewallBody
	ID                    string                     `json:"id"`
	Kind                  string                     `json:"kind"`
	SelfLink              string                     `json:"selfLink"`
	Created               time.Time                  `json:"creationTimestamp"`
	SourceTags            []string                   `json:"sourceTags,omitempty"`
	TargetTags            []string                   `json:"targetTags,omitempty"`
	SourceServiceAccounts []string                   `json:"sourceServiceAccounts,omitempty"`
	DestinationRanges     []string                   `json:"destinationRanges,omitempty"`
	Denied                []provisionedFirewallAllow `json:"denied,omitempty"`
}

const provisionedFirewallFields = "id,kind,selfLink,creationTimestamp,description,name,network,direction,priority,disabled,sourceRanges,targetServiceAccounts,allowed,logConfig,sourceTags,targetTags,sourceServiceAccounts,destinationRanges,denied"

func matchProvisionedFirewall(raw []byte, s firewallSubmission, op networkSubmissionWire) ([]byte, error) {
	var w provisionedFirewallWire
	if decodeNetworkProviderJSON(raw, &w) != nil || !backupAuditExactJSON(raw, "id kind selfLink creationTimestamp description name network direction priority disabled sourceRanges targetServiceAccounts allowed IPProtocol ports logConfig enable metadata sourceTags targetTags sourceServiceAccounts destinationRanges denied") {
		return nil, errFirewallInsert
	}
	var want provisionedFirewallBody
	if json.Unmarshal(s.target.Body, &want) != nil || w.ID != s.firewallID || w.Kind != "compute#firewall" || !computeSelfLinkMatches(w.SelfLink, "projects/"+s.target.Project+"/global/firewalls/"+s.firewallName) || !computeSelfLinkMatches(w.Network, want.Network) || w.Created.IsZero() || w.Created.Before(s.dispatchedAt) || w.Created.After(op.EndTime) || len(w.SourceTags)+len(w.TargetTags)+len(w.SourceServiceAccounts)+len(w.DestinationRanges)+len(w.Denied) != 0 {
		return nil, errFirewallInsert
	}
	// GCP defaults log metadata to INCLUDE_ALL_METADATA. No other policy is accepted.
	if w.LogConfig.Metadata != "" && w.LogConfig.Metadata != "INCLUDE_ALL_METADATA" {
		return nil, errFirewallInsert
	}
	actual := w.provisionedFirewallBody
	actual.Network = want.Network
	actual.LogConfig.Metadata = ""
	a, _ := json.Marshal(actual)
	b, _ := json.Marshal(want)
	if !bytes.Equal(a, b) {
		return nil, errFirewallInsert
	}
	return json.Marshal(w)
}
