// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	_ "embed"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

//go:embed teardown_read.py
var sdkTeardownReadProgram string

//go:embed teardown_delete.py
var teardownDeleteProgram string

var errTeardown = errors.New("teardown stopped; the environment lock and every record are preserved; investigate before any new operation")

var (
	teardownZonePattern   = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+-[a-z]$`)
	teardownRegionPattern = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+$`)
	teardownEtagPattern   = regexp.MustCompile(`^[A-Za-z0-9+/=_"W-]{1,128}$`)
)

// teardownComputeScope is the location kind of each Compute teardown kind.
var teardownComputeScope = map[string]string{
	"compute-firewall": "", "compute-network": "",
	"compute-address": "region", "compute-router": "region", "compute-subnetwork": "region",
	"compute-instance-protection": "zone", "compute-instance": "zone", "compute-disk": "zone",
}

// teardownTarget addresses exactly one recorded resource for the fixed
// teardown read or delete program. Validity is closed per kind.
type teardownTarget struct {
	Account        string          `json:"account"`
	Project        string          `json:"project"`
	Kind           string          `json:"kind"`
	Name           string          `json:"name"`
	Scope          string          `json:"scope,omitempty"`
	ScopeKind      string          `json:"scopeKind,omitempty"`
	Location       string          `json:"location,omitempty"`
	Parent         string          `json:"parent,omitempty"`
	Bucket         string          `json:"bucket,omitempty"`
	Etag           string          `json:"etag,omitempty"`
	Generation     string          `json:"generation,omitempty"`
	Metageneration string          `json:"metageneration,omitempty"`
	RequestID      string          `json:"requestId,omitempty"`
	Body           json.RawMessage `json:"body,omitempty"`
}

func (t teardownTarget) common() bool {
	return accountPattern.MatchString(t.Account) && iamProjectIDPattern.MatchString(t.Project) && t.Name != "" && len(t.Name) <= 1024 && !strings.ContainsAny(t.Name, " \t\r\n")
}

func (t teardownTarget) scoped() bool {
	switch teardownComputeScope[t.Kind] {
	case "region":
		return teardownRegionPattern.MatchString(t.Scope)
	case "zone":
		return teardownZonePattern.MatchString(t.Scope)
	}
	return t.Scope == ""
}

// validRead admits one observation of a recorded resource.
func (t teardownTarget) validRead() bool {
	if t.Kind == "compute-instance-protection" || !t.common() || t.RequestID != "" || len(t.Body) != 0 || t.Etag != "" {
		return false
	}
	switch t.Kind {
	case "compute-operation":
		switch t.ScopeKind {
		case "":
			return t.Scope == ""
		case "region":
			return teardownRegionPattern.MatchString(t.Scope)
		case "zone":
			return teardownZonePattern.MatchString(t.Scope)
		}
		return false
	case "tag-binding":
		return teardownRegionPattern.MatchString(t.Location) && strings.HasPrefix(t.Parent, "//storage.googleapis.com/projects/_/buckets/")
	case "service-account":
		return iamUniqueIDPattern.MatchString(t.Name)
	}
	if _, compute := teardownComputeScope[t.Kind]; compute {
		return teardownDecimalID.MatchString(t.Name) && t.scoped()
	}
	return slices.Contains([]string{"iam-role", "project-policy", "secret", "deny-policy", "tag-key", "tag-value", "bucket", "objects", "alert-policy", "alert-channel", "metric-descriptor", "transfer-job"}, t.Kind) && t.ScopeKind == "" && t.Scope == ""
}

// validDelete admits one preconditioned deletion of a recorded resource.
func (t teardownTarget) validDelete() bool {
	if !t.common() || t.ScopeKind != "" {
		return false
	}
	if _, compute := teardownComputeScope[t.Kind]; compute {
		return teardownDecimalID.MatchString(t.Name) && t.scoped() && diskInsertRequestID.MatchString(t.RequestID) && t.Etag == "" && len(t.Body) == 0
	}
	if t.RequestID != "" || t.Scope != "" {
		return false
	}
	switch t.Kind {
	case "secret", "deny-policy", "iam-role", "tag-key", "tag-value":
		return teardownEtagPattern.MatchString(t.Etag) && len(t.Body) == 0
	case "bucket":
		return teardownDecimalID.MatchString(t.Metageneration) && len(t.Body) == 0
	case "object":
		return teardownDecimalID.MatchString(t.Generation) && t.Bucket != "" && len(t.Body) == 0
	case "tag-binding":
		return teardownRegionPattern.MatchString(t.Location) && len(t.Body) == 0
	case "service-account":
		return iamUniqueIDPattern.MatchString(t.Name) && len(t.Body) == 0
	case "project-binding":
		var policy struct {
			Etag     string            `json:"etag"`
			Version  int               `json:"version"`
			Bindings []json.RawMessage `json:"bindings"`
		}
		return t.Name == t.Project && json.Unmarshal(t.Body, &policy) == nil && policy.Etag != "" && policy.Version == 3 && policy.Bindings != nil
	case "alert-policy", "alert-channel", "metric-descriptor", "transfer-job":
		return t.Etag == "" && len(t.Body) == 0
	}
	return false
}

// teardownObservation is one fixed-program read: exists is false only for a
// provider not-found answer.
type teardownObservation struct {
	Exists   bool            `json:"exists"`
	Resource json.RawMessage `json:"resource"`
}
