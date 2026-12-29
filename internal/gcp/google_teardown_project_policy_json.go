// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Teardown passes the full policy into the existing member-removal boundary.
// Preserve unrelated bindings, audit configuration and future fields, including
// optional zero values that a generated response round-trip would omit.
func googleTeardownProjectPolicyJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil || !teardownObjectsValidSurrogates(raw) {
		return nil, errTeardown
	}
	normalized, err := normalizeTeardownPolicy(fields, "policy")
	if err != nil || teardownPolicyLegacySize(normalized) > int(readStdoutLimit) {
		return nil, errTeardown
	}
	return normalized, nil
}

func teardownPolicyFields(kind string) map[string]string {
	switch kind {
	case "policy":
		return map[string]string{"version": "integer", "etag": "bytes", "bindings": "list:binding", "auditConfigs": "list:audit"}
	case "binding":
		return map[string]string{"role": "string", "members": "list:string", "condition": "condition"}
	case "condition":
		return map[string]string{"expression": "string", "title": "string", "description": "string", "location": "string"}
	case "audit":
		return map[string]string{"service": "string", "auditLogConfigs": "list:log"}
	case "log":
		return map[string]string{"logType": "enum", "exemptedMembers": "list:string"}
	}
	return nil
}

func normalizeTeardownPolicy(fields map[string]json.RawMessage, kind string) ([]byte, error) {
	for key, shape := range teardownPolicyFields(kind) {
		for actual := range fields {
			if strings.EqualFold(actual, key) && actual != key {
				return nil, errTeardown
			}
		}
		value, ok := fields[key]
		if !ok {
			continue
		}
		value = bytes.TrimSpace(value)
		if bytes.Equal(value, []byte("null")) && shape != "enum" {
			delete(fields, key)
			continue
		}
		if strings.HasPrefix(shape, "list:") {
			itemShape := strings.TrimPrefix(shape, "list:")
			var items []json.RawMessage
			if len(value) > 0 && ((itemShape == "string" && value[0] == '"') || (itemShape != "string" && value[0] == '{')) {
				items = []json.RawMessage{value}
			} else if json.Unmarshal(value, &items) != nil {
				return nil, errTeardown
			}
			if len(items) == 0 {
				delete(fields, key)
				continue
			}
			for i, item := range items {
				normalized, err := teardownPolicyValue(item, itemShape)
				if err != nil {
					return nil, errTeardown
				}
				items[i] = normalized
			}
			fields[key], _ = json.Marshal(items)
			continue
		}
		normalized, err := teardownPolicyValue(value, shape)
		if err != nil {
			return nil, errTeardown
		}
		fields[key] = normalized
	}
	return json.Marshal(fields)
}

func teardownPolicyValue(value json.RawMessage, shape string) (json.RawMessage, error) {
	value = bytes.TrimSpace(value)
	switch shape {
	case "string":
		var text string
		if bytes.Equal(value, []byte("null")) || json.Unmarshal(value, &text) != nil {
			return nil, errTeardown
		}
		return json.Marshal(text)
	case "integer":
		return teardownSecretInteger(value, false)
	case "bytes":
		var text string
		if json.Unmarshal(value, &text) != nil {
			return nil, errTeardown
		}
		decoded, err := base64.URLEncoding.DecodeString(text)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil, errTeardown
		}
		return json.RawMessage(strconv.Quote(base64.URLEncoding.EncodeToString(decoded))), nil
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
		if name, ok := map[string]string{"1": "ADMIN_READ", "2": "DATA_WRITE", "3": "DATA_READ"}[string(number)]; ok {
			return json.RawMessage(strconv.Quote(name)), nil
		}
		return number, nil
	default:
		var fields map[string]json.RawMessage
		if json.Unmarshal(value, &fields) != nil || fields == nil {
			return nil, errTeardown
		}
		return normalizeTeardownPolicy(fields, shape)
	}
}

// The legacy process envelope and ASCII-escaped strings count toward stdout.
// Go HTML escapes can only make this bound more conservative.
func teardownPolicyLegacySize(raw []byte) int {
	size := len("{\"exists\": true, \"resource\": }\n") + teardownObjectsLegacySize(raw)
	for _, r := range string(raw) {
		if r >= 127 {
			width := 6
			if r > 0xffff {
				width = 12
			}
			size += width - utf8.RuneLen(r)
		}
	}
	return size
}
