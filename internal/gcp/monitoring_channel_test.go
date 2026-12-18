// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func channelFixture() map[string]any {
	return map[string]any{"name": "projects/example-project/notificationChannels/12345", "type": "email", "displayName": "example", "description": "synthetic", "enabled": true, "labels": map[string]any{"email_address": "alerts@example.invalid"}, "userLabels": map[string]any{"managed_by": "ctrldb", "service": "mongodb"}, "creationRecord": map[string]any{"mutateTime": "2026-09-01T12:00:00Z"}, "mutationRecords": []any{map[string]any{"mutateTime": "2026-09-01T12:00:00Z"}}}
}
func TestMonitoringEmailProjectionPreservesProviderStates(t *testing.T) {
	for _, status := range []string{"omitted", "VERIFICATION_STATUS_UNSPECIFIED", "VERIFIED", "UNVERIFIED"} {
		for _, enabled := range []string{"true", "false", "omitted"} {
			t.Run(status+"/"+enabled, func(t *testing.T) {
				w := channelFixture()
				if status != "omitted" {
					w["verificationStatus"] = status
				}
				if enabled == "omitted" {
					delete(w, "enabled")
				} else {
					w["enabled"] = enabled == "true"
				}
				raw, _ := json.Marshal(w)
				got, err := parseMonitoringChannel(raw, "example-project", "123456789012")
				if err != nil || got.id != "12345" || got.enabledKnown != (enabled != "omitted") {
					t.Fatal("provider shape rejected", err)
				}
				if got.emailConfigurationMatches("alerts@example.invalid") != (enabled == "true" && status != "UNVERIFIED") || got.emailConfigurationMatches("other@example.invalid") {
					t.Fatal("disabled/unverified/foreign destination admitted")
				}
			})
		}
	}
}
func TestMonitoringChannelRejectsAmbiguousAndMalformedResponses(t *testing.T) {
	for _, fault := range []string{"foreign project", "bad ID", "unknown verification", "null enabled", "string enabled", "duplicate", "nested duplicate", "unknown field", "field case", "trailing", "extra email label", "missing destination", "display mailbox", "invalid timestamp", "mutation field case", "null mutation", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			w := channelFixture()
			switch fault {
			case "foreign project":
				w["name"] = "projects/other-project/notificationChannels/12345"
			case "bad ID":
				w["name"] = "projects/example-project/notificationChannels/012345"
			case "unknown verification":
				w["verificationStatus"] = "MAYBE"
			case "null enabled":
				w["enabled"] = nil
			case "string enabled":
				w["enabled"] = "true"
			case "unknown field":
				w["unrecognized"] = true
			case "field case":
				delete(w, "enabled")
				w["Enabled"] = true
			case "extra email label":
				w["labels"].(map[string]any)["other"] = "secret-value"
			case "missing destination":
				w["labels"] = map[string]any{}
			case "display mailbox":
				w["labels"].(map[string]any)["email_address"] = "Example <alerts@example.invalid>"
			case "mutation field case":
				w["creationRecord"] = map[string]any{"MutateTime": "2026-09-01T12:00:00Z"}
			case "null mutation":
				w["mutationRecords"] = []any{nil}
			case "invalid timestamp":
				w["creationRecord"].(map[string]any)["mutateTime"] = "bad"
			}
			raw, _ := json.Marshal(w)
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"enabled":true,`), raw[1:]...)
			case "nested duplicate":
				raw = bytes.Replace(raw, []byte(`"email_address":"alerts@example.invalid"`), []byte(`"email_address":"alerts@example.invalid","email_address":"other@example.invalid"`), 1)
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			case "oversize":
				raw = bytes.Repeat([]byte("x"), 16385)
			}
			got, err := parseMonitoringChannel(raw, "example-project", "123456789012")
			if err == nil || got != (monitoringChannel{}) || strings.Contains(err.Error(), "secret-value") {
				t.Fatal("ambiguous response accepted or diagnostic leaked")
			}
		})
	}
}
func TestMonitoringChannelAcceptsProjectAliasWithoutRetainingUnsupportedSecrets(t *testing.T) {
	w := channelFixture()
	w["name"] = "projects/123456789012/notificationChannels/12345"
	w["type"] = "webhook_basicauth"
	w["labels"] = map[string]any{"password": "secret-value", "url": "https://example.invalid/hook"}
	raw, _ := json.Marshal(w)
	got, err := parseMonitoringChannel(raw, "example-project", "123456789012")
	if err != nil || got.id != "12345" || got.emailConfigurationMatches("") || strings.Contains(fmt.Sprintf("%+v", got), "secret-value") {
		t.Fatal("unsupported channel became email or retained secret", err)
	}
}
