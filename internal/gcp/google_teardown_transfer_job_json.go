// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
)

func googleTeardownTransferJobJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil || !teardownObjectsValidSurrogates(raw) {
		return nil, errTeardown
	}
	normalized, err := normalizeTeardownTransfer(fields, "TransferJob")
	// The legacy teardown process uses the same ASCII JSON envelope for all
	// full-resource observations, including jobs and project policies.
	if err != nil || teardownPolicyLegacySize(normalized) > int(readStdoutLimit) {
		return nil, errTeardown
	}
	return normalized, nil
}

func normalizeTeardownTransfer(fields map[string]json.RawMessage, kind string) ([]byte, error) {
	schema, ok := teardownTransferShapes[kind]
	if !ok {
		return nil, errTeardown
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
		if bytes.Equal(value, []byte("null")) && !strings.HasPrefix(shape, "enum:") && !strings.HasPrefix(shape, "list:enum:") {
			delete(fields, key)
			continue
		}
		if strings.HasPrefix(shape, "list:") {
			itemShape := strings.TrimPrefix(shape, "list:")
			// Protorpc leaves scalar enum strings scalar; repeated string fields
			// instead wrap a scalar string into a one-element list.
			if strings.HasPrefix(itemShape, "enum:") && len(value) > 0 && value[0] == '"' {
				normalized, err := teardownTransferValue(value, itemShape)
				if err != nil {
					return nil, errTeardown
				}
				fields[key] = normalized
				continue
			}
			var items []json.RawMessage
			if itemShape == "string" && len(value) > 0 && value[0] == '"' {
				items = []json.RawMessage{value}
			} else if bytes.Equal(value, []byte("null")) || json.Unmarshal(value, &items) != nil {
				return nil, errTeardown
			}
			if len(items) == 0 {
				delete(fields, key)
				continue
			}
			preserveEnumList := false
			for i, item := range items {
				if bytes.Equal(bytes.TrimSpace(item), []byte("null")) {
					return nil, errTeardown
				}
				normalized, err := teardownTransferValue(item, itemShape)
				if err != nil {
					return nil, errTeardown
				}
				if strings.HasPrefix(itemShape, "enum:") && !teardownTransferKnownEnum(item, strings.TrimPrefix(itemShape, "enum:")) {
					preserveEnumList = true
				}
				items[i] = normalized
			}
			if preserveEnumList {
				// One unknown enum makes the SDK preserve the entire original
				// array, including numeric entries that would otherwise map.
				fields[key] = value
			} else {
				fields[key], _ = json.Marshal(items)
			}
			continue
		}
		normalized, err := teardownTransferValue(value, shape)
		if err != nil {
			return nil, errTeardown
		}
		fields[key] = normalized
	}
	return json.Marshal(fields)
}

func teardownTransferValue(value json.RawMessage, shape string) (json.RawMessage, error) {
	value = bytes.TrimSpace(value)
	switch {
	case shape == "string":
		var text string
		if bytes.Equal(value, []byte("null")) || json.Unmarshal(value, &text) != nil {
			return nil, errTeardown
		}
		return json.Marshal(text)
	case shape == "bool":
		if !bytes.Equal(value, []byte("true")) && !bytes.Equal(value, []byte("false")) {
			return nil, errTeardown
		}
		return value, nil
	case shape == "integer":
		return teardownSecretInteger(value, false)
	case strings.HasPrefix(shape, "enum:"):
		names, ok := teardownTransferEnums[strings.TrimPrefix(shape, "enum:")]
		if !ok {
			return nil, errTeardown
		}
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
		if name, known := names[string(number)]; known {
			return json.Marshal(name)
		}
		return number, nil
	default:
		var fields map[string]json.RawMessage
		if json.Unmarshal(value, &fields) != nil || fields == nil {
			return nil, errTeardown
		}
		return normalizeTeardownTransfer(fields, shape)
	}
}

func teardownTransferKnownEnum(value json.RawMessage, kind string) bool {
	value = bytes.TrimSpace(value)
	names := teardownTransferEnums[kind]
	if len(value) > 0 && value[0] == '"' {
		var text string
		if json.Unmarshal(value, &text) != nil {
			return false
		}
		for _, name := range names {
			if name == text {
				return true
			}
		}
		return false
	}
	number, err := teardownSecretInteger(value, false)
	if err != nil {
		return false
	}
	_, known := names[string(number)]
	return known
}
