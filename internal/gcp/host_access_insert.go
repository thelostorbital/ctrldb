// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"slices"
	"strings"
)

//go:embed host_access_insert.py
var hostAccessInsertProgram string
var errHostAccess = errors.New("host resource access incomplete; preserve original records and investigate")

type sdkHostAccessTarget struct {
	Account     string          `json:"account"`
	Project     string          `json:"project"`
	Kind        string          `json:"kind"`
	RequestID   string          `json:"requestId"`
	Body        json.RawMessage `json:"body"`
	PriorPolicy json.RawMessage `json:"priorPolicy,omitempty"`
	Binding     json.RawMessage `json:"binding,omitempty"`
}

func (t sdkHostAccessTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || len(t.Body) == 0 || len(t.Body) > 128<<10 || len(t.PriorPolicy) > 128<<10 || len(t.Binding) > 16<<10 {
		return false
	}
	switch t.Kind {
	case "host-read-role":
		if len(t.PriorPolicy) != 0 || len(t.Binding) != 0 {
			return false
		}
		var b provision.HostReadRoleBody
		if decodeProviderJSON(t.Body, &b, false) != nil || !iamRoleIDPattern.MatchString(b.RoleID) || !strings.HasPrefix(b.RoleID, "ctrldbHostRead_") || b.Role.Title != "CtrlDB host resource observer" || !provisionedNetworkDescription.MatchString(b.Role.Description) || b.Role.Stage != "GA" || !slices.Equal(b.Role.IncludedPermissions, []string{"compute.disks.get", "compute.instances.get", "storage.buckets.get", "storage.objects.get"}) {
			return false
		}
		raw, _ := json.Marshal(b)
		return bytes.Equal(raw, t.Body)
	case "host-read-binding":
		_, wanted, err := hostReadMergedPolicy(t.Project, t.PriorPolicy, t.Binding)
		if err != nil {
			return false
		}
		raw, err := iamRenderPolicyDocument(wanted)
		return err == nil && bytes.Equal(raw, t.Body)
	case "host-metrics-role":
		var b provision.HostReadRoleBody
		if len(t.PriorPolicy) != 0 || len(t.Binding) != 0 || decodeProviderJSON(t.Body, &b, false) != nil || !validHostMetricsRole(b) {
			return false
		}
		raw, _ := json.Marshal(b)
		return bytes.Equal(raw, t.Body)
	case "host-metrics-binding":
		_, wanted, err := hostMetricsMergedPolicy(t.Project, t.PriorPolicy, t.Binding)
		if err != nil {
			return false
		}
		raw, err := iamRenderPolicyDocument(wanted)
		return err == nil && bytes.Equal(raw, t.Body)
	}
	return false
}
