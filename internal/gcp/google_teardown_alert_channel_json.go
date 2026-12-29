// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
)

func googleTeardownAlertChannelJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil || !teardownObjectsValidSurrogates(raw) {
		return nil, errTeardown
	}
	normalized, err := normalizeTeardownAlertChannel(fields, "channel")
	if err != nil || teardownPolicyLegacySize(normalized) > int(readStdoutLimit) {
		return nil, errTeardown
	}
	return normalized, nil
}

// Preserve the full SDK observation, including future fields. The eligibility
// projection used by notification delivery has a different contract.
func normalizeTeardownAlertChannel(fields map[string]json.RawMessage, kind string) ([]byte, error) {
	schema := map[string]string{"mutateTime": "string", "mutatedBy": "string"}
	if kind == "channel" {
		schema = map[string]string{
			"name": "string", "type": "string", "displayName": "string", "description": "string",
			"enabled": "bool", "verificationStatus": "enum", "creationRecord": "record",
			"mutationRecords": "records", "labels": "map", "userLabels": "map",
		}
	}
	for key, shape := range schema {
		for actual := range fields {
			if strings.EqualFold(actual, key) && actual != key {
				return nil, errTeardown
			}
		}
		value, present := fields[key]
		if !present {
			continue
		}
		value = bytes.TrimSpace(value)
		if bytes.Equal(value, []byte("null")) && shape != "enum" {
			delete(fields, key)
			continue
		}
		if shape == "records" {
			var items []json.RawMessage
			if len(value) > 0 && value[0] == '{' {
				items = []json.RawMessage{value}
			} else if json.Unmarshal(value, &items) != nil {
				return nil, errTeardown
			}
			if len(items) == 0 {
				delete(fields, key)
				continue
			}
			for i, item := range items {
				var err error
				items[i], err = teardownAlertChannelValue(item, "record")
				if err != nil {
					return nil, errTeardown
				}
			}
			fields[key], _ = json.Marshal(items)
			continue
		}
		normalized, err := teardownAlertChannelValue(value, shape)
		if err != nil {
			return nil, errTeardown
		}
		fields[key] = normalized
	}
	return json.Marshal(fields)
}

func teardownAlertChannelValue(value json.RawMessage, shape string) (json.RawMessage, error) {
	value = bytes.TrimSpace(value)
	switch shape {
	case "string", "bool":
		return teardownAlertPolicyValue(value, shape)
	case "enum":
		if bytes.Equal(value, []byte("null")) {
			return value, nil
		}
		if len(value) > 0 && value[0] == '"' {
			var text string
			if json.Unmarshal(value, &text) != nil || text == "" {
				return nil, errTeardown
			}
			return value, nil
		}
		number, err := teardownSecretInteger(value, false)
		if err != nil || string(number) == "0" {
			return nil, errTeardown
		}
		if name, ok := map[string]string{"1": "UNVERIFIED", "2": "VERIFIED"}[string(number)]; ok {
			return json.Marshal(name)
		}
		return number, nil
	case "record", "map":
		var fields map[string]json.RawMessage
		if json.Unmarshal(value, &fields) != nil || fields == nil {
			return nil, errTeardown
		}
		if shape == "record" {
			return normalizeTeardownAlertChannel(fields, "record")
		}
		for key, item := range fields {
			normalized, err := teardownAlertPolicyValue(item, "string")
			if err != nil {
				return nil, errTeardown
			}
			fields[key] = normalized
		}
		return json.Marshal(fields)
	default:
		return nil, errTeardown
	}
}
