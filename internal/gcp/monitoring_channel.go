// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// A read projection only. Provider verification is not current delivery proof;
// labels/display names do not establish ownership or permission to mutate.
// Unsupported channel labels can contain secrets and are never retained here.
type monitoringChannel struct {
	name, id, kind, email, verification string
	enabled, enabledKnown               bool
}

// This is necessary configuration eligibility only, not delivery acceptance.
func (v monitoringChannel) emailConfigurationMatches(destination string) bool {
	return v.kind == "email" && v.email == destination && v.enabledKnown && v.enabled && v.verification != "UNVERIFIED"
}

var monitoringChannelKind = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Shape includes fields observed from the provider; omitted verificationStatus
// represents the documented unspecified/not-applicable state, not UNVERIFIED.
// https://docs.cloud.google.com/monitoring/api/ref_v3/rest/v3/projects.notificationChannels
func parseMonitoringChannel(raw []byte, project, projectNumber string) (monitoringChannel, error) {
	fail := func() (monitoringChannel, error) {
		return monitoringChannel{}, errors.New("notification channel response rejected")
	}
	if len(raw) == 0 || len(raw) > 16<<10 || !runProjectPattern.MatchString(project) || !iamUniqueIDPattern.MatchString(projectNumber) {
		return fail()
	}
	type mutation struct {
		Time string `json:"mutateTime"`
		By   string `json:"mutatedBy"`
	}
	var w struct {
		Name         string            `json:"name"`
		Type         string            `json:"type"`
		DisplayName  string            `json:"displayName"`
		Description  string            `json:"description"`
		Labels       map[string]string `json:"labels"`
		UserLabels   map[string]string `json:"userLabels"`
		Enabled      *bool             `json:"enabled"`
		Verification string            `json:"verificationStatus"`
		Creation     *mutation         `json:"creationRecord"`
		Mutations    []mutation        `json:"mutationRecords"`
	}
	if decodeProviderJSON(raw, &w, false) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail()
	}
	allowed := " name type displayName description labels userLabels enabled verificationStatus creationRecord mutationRecords "
	for key, value := range fields {
		if !strings.Contains(allowed, " "+key+" ") || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail()
		}
	}
	if creation, present := fields["creationRecord"]; present && !backupAuditExactJSON(creation, "mutateTime mutatedBy") {
		return fail()
	}
	var rawMutations []json.RawMessage
	if value, present := fields["mutationRecords"]; present {
		if json.Unmarshal(value, &rawMutations) != nil {
			return fail()
		}
		for _, record := range rawMutations {
			if !backupAuditExactJSON(record, "mutateTime mutatedBy") {
				return fail()
			}
		}
	}
	parts := strings.Split(w.Name, "/")
	if len(parts) != 4 || parts[0] != "projects" || (parts[1] != project && parts[1] != projectNumber) || parts[2] != "notificationChannels" || !iamUniqueIDPattern.MatchString(parts[3]) || !monitoringChannelKind.MatchString(w.Type) {
		return fail()
	}
	switch w.Verification {
	case "", "VERIFICATION_STATUS_UNSPECIFIED", "VERIFIED", "UNVERIFIED":
	default:
		return fail()
	}
	records := append([]mutation(nil), w.Mutations...)
	if w.Creation != nil {
		records = append(records, *w.Creation)
	}
	for _, r := range records {
		if _, err := time.Parse(time.RFC3339Nano, r.Time); err != nil {
			return fail()
		}
	}
	result := monitoringChannel{name: w.Name, id: parts[3], kind: w.Type, verification: w.Verification, enabledKnown: w.Enabled != nil}
	if w.Enabled != nil {
		result.enabled = *w.Enabled
	}
	if w.Type == "email" {
		destination := w.Labels["email_address"]
		address, err := mail.ParseAddress(destination)
		if len(w.Labels) != 1 || len(destination) > 254 || err != nil || address.Address != destination || address.Name != "" {
			return fail()
		}
		result.email = destination
	}
	return result, nil
}
