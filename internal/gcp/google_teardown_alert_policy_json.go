// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

func googleTeardownAlertPolicyJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil || !teardownObjectsValidSurrogates(raw) {
		return nil, errTeardown
	}
	normalized, err := normalizeTeardownAlertPolicy(fields, "AlertPolicy")
	// The legacy teardown process uses the same ASCII JSON envelope for all
	// full-resource observations, including alert policies.
	if err != nil || teardownPolicyLegacySize(normalized) > int(readStdoutLimit) {
		return nil, errTeardown
	}
	return normalized, nil
}

func normalizeTeardownAlertPolicy(fields map[string]json.RawMessage, kind string) ([]byte, error) {
	schema, ok := teardownAlertPolicyShapes[kind]
	if !ok {
		return nil, errTeardown
	}
	if itemShape, mapped := schema["$map"]; mapped {
		for key, value := range fields {
			normalized, err := teardownAlertPolicyValue(value, itemShape)
			if err != nil {
				return nil, errTeardown
			}
			fields[key] = normalized
		}
		return json.Marshal(fields)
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
				normalized, err := teardownAlertPolicyValue(value, itemShape)
				if err != nil {
					return nil, errTeardown
				}
				fields[key] = normalized
				continue
			}
			var items []json.RawMessage
			if itemShape == "string" && len(value) > 0 && value[0] == '"' {
				items = []json.RawMessage{value}
			} else if _, message := teardownAlertPolicyShapes[itemShape]; message && len(value) > 0 && value[0] == '{' {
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
				normalized, err := teardownAlertPolicyValue(item, itemShape)
				if err != nil {
					return nil, errTeardown
				}
				if strings.HasPrefix(itemShape, "enum:") && !teardownAlertPolicyKnownEnum(item, strings.TrimPrefix(itemShape, "enum:")) {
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
		normalized, err := teardownAlertPolicyValue(value, shape)
		if err != nil {
			return nil, errTeardown
		}
		fields[key] = normalized
	}
	return json.Marshal(fields)
}

func teardownAlertPolicyValue(value json.RawMessage, shape string) (json.RawMessage, error) {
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
	case shape == "any":
		if !json.Valid(value) {
			return nil, errTeardown
		}
		return value, nil
	case shape == "integer-string":
		return teardownSecretInteger(value, true)
	case shape == "double":
		text := string(value)
		if len(value) > 0 && value[0] == '"' {
			if json.Unmarshal(value, &text) != nil {
				return nil, errTeardown
			}
		}
		text = strings.TrimSpace(text)
		// Python's legacy JSON codec accepts decimal doubles, never Go's
		// hexadecimal float syntax. Preserve finite decimal formatting.
		if strings.ContainsAny(text, "xXpP_") {
			return nil, errTeardown
		}
		number, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsInf(number, 0) || math.IsNaN(number) {
			return nil, errTeardown
		}
		return teardownAlertPolicyDouble(number), nil
	case shape == "integer":
		return teardownSecretInteger(value, false)
	case strings.HasPrefix(shape, "enum:"):
		names, ok := teardownAlertPolicyEnums[strings.TrimPrefix(shape, "enum:")]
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
		return normalizeTeardownAlertPolicy(fields, shape)
	}
}

func teardownAlertPolicyKnownEnum(value json.RawMessage, kind string) bool {
	value = bytes.TrimSpace(value)
	names := teardownAlertPolicyEnums[kind]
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

// Python JSON retains a decimal point for integral doubles, and uses fixed
// notation for exponents in [-4,16). Keep those internal numeric spellings.
func teardownAlertPolicyDouble(value float64) json.RawMessage {
	scientific := strconv.FormatFloat(value, 'e', -1, 64)
	_, exponent, _ := strings.Cut(scientific, "e")
	power, _ := strconv.Atoi(exponent)
	if power >= -4 && power < 16 {
		fixed := strconv.FormatFloat(value, 'f', -1, 64)
		if !strings.Contains(fixed, ".") {
			fixed += ".0"
		}
		return json.RawMessage(fixed)
	}
	return json.RawMessage(scientific)
}
