// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
)

//go:embed disk_insert.py
var diskInsertProgram string
var errDiskInsert = errors.New("disk insertion outcome unknown; preserve original intent and investigate before retrying")
var diskLabelKey = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
var diskLabelValue = regexp.MustCompile(`^[a-z0-9_-]{0,63}$`)

// This fixed transport target is private and grants no approval. A production
// caller must bind Body to its reviewed disk request, prove permissions and
// absence, hold continuous ownership, and persist the request UUID and intent
// before calling the process boundary. The response is not a completed disk.
type sdkDiskInsertTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	Zone      string          `json:"zone"`
	RequestID string          `json:"requestId"`
	Body      json.RawMessage `json:"body"`
}

func (t sdkDiskInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !hostDiskZonePattern.MatchString(t.Zone) || !diskInsertRequestID.MatchString(t.RequestID) || len(t.Body) > 16<<10 {
		return false
	}
	var body provisionedDiskBody
	if decodeNetworkProviderJSON(t.Body, &body) != nil {
		return false
	}
	raw, err := json.Marshal(body)
	if err != nil || !bytes.Equal(raw, t.Body) || !networkNamePattern.MatchString(body.Name) || len(body.Labels) == 0 || len(body.Labels) > 64 {
		return false
	}
	size, err := strconv.ParseInt(body.SizeGb, 10, 64)
	if err != nil || size <= 0 || strconv.FormatInt(size, 10) != body.SizeGb {
		return false
	}
	prefix := "projects/" + t.Project + "/zones/" + t.Zone + "/diskTypes/"
	if body.Type != prefix+"pd-standard" && body.Type != prefix+"pd-balanced" && body.Type != prefix+"pd-ssd" {
		return false
	}
	if body.SourceImage != "" && !validImageSource(body.SourceImage) {
		return false
	}
	for key, value := range body.Labels {
		if !diskLabelKey.MatchString(key) || !diskLabelValue.MatchString(value) {
			return false
		}
	}
	return true
}
