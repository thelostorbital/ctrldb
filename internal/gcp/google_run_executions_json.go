// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type googleRunExecutionRow struct {
	name, uid, sortTime string
	unstarted           bool
	projected           json.RawMessage
}

// Check exact keys and scalar types before the generated API decoder can
// discard unknown fields, accept aliases, or lose optional zero values.
func googleExecutionObject(raw []byte, allowed string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, googleRunExecutionsFailure()
	}
	for key, value := range fields {
		if !slices.Contains(strings.Fields(allowed), key) || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, googleRunExecutionsFailure()
		}
	}
	return fields, nil
}

func googleExecutionString(raw []byte) (string, error) {
	var value string
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &value) != nil {
		return "", googleRunExecutionsFailure()
	}
	return value, nil
}

func googleExecutionInteger(fields map[string]json.RawMessage, key string) error {
	raw, exists := fields[key]
	if !exists {
		return nil
	}
	text := string(bytes.TrimSpace(raw))
	if strings.HasPrefix(text, `"`) {
		var err error
		text, err = googleExecutionString(raw)
		if err != nil {
			return err
		}
	}
	number, err := strconv.ParseInt(text, 10, 64)
	if err != nil || strconv.FormatInt(number, 10) != text {
		return googleRunExecutionsFailure()
	}
	fields[key] = json.RawMessage(text)
	return nil
}

func googleRunExecutionPage(raw []byte, target googleRunExecutionsTarget) ([]byte, []googleRunExecutionRow, error) {
	fail := func() ([]byte, []googleRunExecutionRow, error) { return nil, nil, googleRunExecutionsFailure() }
	if !utf8.Valid(raw) || !teardownObjectsValidSurrogates(raw) {
		return fail()
	}
	page, err := googleExecutionObject(raw, "items metadata unreachable")
	if err != nil {
		return fail()
	}
	if value, exists := page["metadata"]; exists {
		metadata, err := googleExecutionObject(value, "continue")
		if err != nil {
			return fail()
		}
		if token, exists := metadata["continue"]; exists {
			if _, err := googleExecutionString(token); err != nil {
				return fail()
			}
		}
	}
	if value, exists := page["unreachable"]; exists {
		var locations []string
		if json.Unmarshal(value, &locations) != nil || len(locations) != 0 {
			return fail()
		}
	}
	var items []json.RawMessage
	if value, exists := page["items"]; exists && json.Unmarshal(value, &items) != nil {
		return fail()
	}
	rows := make([]googleRunExecutionRow, 0, len(items))
	for i, item := range items {
		normalized, row, err := googleRunExecutionItem(item, target)
		if err != nil {
			return fail()
		}
		items[i] = normalized
		rows = append(rows, row)
	}
	if _, exists := page["items"]; exists {
		page["items"], _ = json.Marshal(items)
	}
	encoded, err := json.Marshal(page)
	if err != nil {
		return fail()
	}
	return encoded, rows, nil
}

func googleRunExecutionItem(raw []byte, target googleRunExecutionsTarget) ([]byte, googleRunExecutionRow, error) {
	fail := func() ([]byte, googleRunExecutionRow, error) {
		return nil, googleRunExecutionRow{}, googleRunExecutionsFailure()
	}
	fields, err := googleExecutionObject(raw, "metadata status")
	if err != nil {
		return fail()
	}
	metadata, err := googleExecutionObject(fields["metadata"], "name namespace uid generation labels creationTimestamp")
	if err != nil || googleExecutionInteger(metadata, "generation") != nil {
		return fail()
	}
	var identity struct {
		Name, Namespace, UID string
		Generation           int64
		Labels               map[string]string
		CreationTimestamp    string
	}
	metadataRaw, _ := json.Marshal(metadata)
	if json.Unmarshal(metadataRaw, &identity) != nil || !runJobNamePattern.MatchString(identity.Name) || !strings.HasPrefix(identity.Name, target.Job+"-") || !validProviderUID(identity.UID) || identity.Generation <= 0 || (identity.Namespace != target.Identity.Project && identity.Namespace != target.Identity.ProjectNumber) || identity.Labels["run.googleapis.com/job"] != target.Job {
		return fail()
	}
	// String maps have literal keys. Reject null values instead of letting
	// encoding/json silently turn them into empty strings.
	var labels map[string]json.RawMessage
	if json.Unmarshal(metadata["labels"], &labels) != nil {
		return fail()
	}
	for _, value := range labels {
		if _, err := googleExecutionString(value); err != nil {
			return fail()
		}
	}
	row := googleRunExecutionRow{name: identity.Name, uid: identity.UID, sortTime: identity.CreationTimestamp, unstarted: true}
	fields["metadata"] = metadataRaw
	var status map[string]json.RawMessage
	var conditions []json.RawMessage
	if rawStatus, exists := fields["status"]; exists {
		status, err = googleExecutionObject(rawStatus, "observedGeneration runningCount completionTime conditions")
		if err != nil || googleExecutionInteger(status, "observedGeneration") != nil || googleExecutionInteger(status, "runningCount") != nil {
			return fail()
		}
		if value, exists := status["completionTime"]; exists {
			if _, err := googleExecutionString(value); err != nil {
				return fail()
			}
		}
		if value, exists := status["conditions"]; exists && json.Unmarshal(value, &conditions) != nil {
			return fail()
		}
		seen := map[string]bool{}
		for i, value := range conditions {
			condition, err := googleExecutionObject(value, "type status lastTransitionTime")
			if err != nil {
				return fail()
			}
			kind, kindErr := googleExecutionString(condition["type"])
			state, stateErr := googleExecutionString(condition["status"])
			if kindErr != nil || stateErr != nil || kind == "" || seen[kind] || (state != "True" && state != "False" && state != "Unknown") {
				return fail()
			}
			seen[kind] = true
			transition := ""
			if value, exists := condition["lastTransitionTime"]; exists {
				transition, err = googleExecutionString(value)
				if err != nil {
					return fail()
				}
			}
			if kind == "Started" {
				// The SDK Conditions wrapper maps Unknown to None. Its sort
				// treats that as unstarted, while False counts as started.
				row.unstarted = state == "Unknown"
				if transition != "" {
					row.sortTime = transition
				}
			}
			delete(condition, "lastTransitionTime")
			conditions[i], _ = json.Marshal(condition)
		}
		// Preserve the complete normalized API response for the typed client.
		fields["status"], _ = json.Marshal(status)
	}
	if _, err := time.Parse(time.RFC3339Nano, row.sortTime); err != nil {
		return fail()
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return fail()
	}
	delete(metadata, "creationTimestamp")
	fields["metadata"], _ = json.Marshal(metadata)
	if status != nil {
		if len(conditions) == 0 {
			delete(status, "conditions")
		} else {
			status["conditions"], _ = json.Marshal(conditions)
		}
		fields["status"], _ = json.Marshal(status)
	}
	row.projected, err = json.Marshal(fields)
	if err != nil {
		return fail()
	}
	return encoded, row, nil
}
