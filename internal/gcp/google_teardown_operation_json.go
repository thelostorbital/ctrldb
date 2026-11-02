// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"strconv"

	computejson "google.golang.org/api/compute/v1"
)

// Full operation observations are interpreted by the teardown domain, not
// persisted as canonical provider JSON. In particular, null error is absent,
// while an empty error object must survive so polling fails closed.
func googleTeardownGlobalOperationJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	normalized, validation, err := normalizeTeardownOperation(fields, "operation")
	var wire computejson.Operation
	if err != nil || int64(len(normalized)) > readStdoutLimit || json.Unmarshal(validation, &wire) != nil || wire.Name == "" {
		return nil, errTeardown
	}
	return normalized, nil
}

type teardownOperationFields struct {
	integers, quoted, floating []string
	children, repeated, maps   map[string]string
}

// These are the pinned SDK Operation message fields. Map entry wrappers are
// SDK implementation details, not arrays on the provider wire.
func teardownOperationFieldsFor(kind string) teardownOperationFields {
	switch kind {
	case "operation":
		return teardownOperationFields{integers: []string{"httpErrorStatusCode", "progress"}, quoted: []string{"id", "targetId"}, children: map[string]string{"error": "error", "instancesBulkInsertOperationMetadata": "bulk", "setCommonInstanceMetadataOperationMetadata": "metadata"}, repeated: map[string]string{"warnings": "warning"}}
	case "error":
		return teardownOperationFields{repeated: map[string]string{"errors": "errorEntry"}}
	case "errorEntry":
		return teardownOperationFields{repeated: map[string]string{"errorDetails": "errorDetail"}}
	case "errorDetail":
		return teardownOperationFields{children: map[string]string{"errorInfo": "errorInfo", "help": "help", "localizedMessage": "leaf", "quotaInfo": "quota"}}
	case "errorInfo":
		return teardownOperationFields{maps: map[string]string{"metadatas": "string"}}
	case "help":
		return teardownOperationFields{repeated: map[string]string{"links": "leaf"}}
	case "quota":
		return teardownOperationFields{floating: []string{"limit", "futureLimit"}, maps: map[string]string{"dimensions": "string"}}
	case "bulk":
		return teardownOperationFields{maps: map[string]string{"perLocationStatus": "bulkStatus"}}
	case "bulkStatus":
		return teardownOperationFields{integers: []string{"createdVmCount", "deletedVmCount", "failedToCreateVmCount", "targetVmCount"}}
	case "metadata":
		return teardownOperationFields{maps: map[string]string{"perLocationOperations": "metadataStatus"}}
	case "metadataStatus":
		return teardownOperationFields{children: map[string]string{"error": "statusError"}}
	case "statusError":
		return teardownOperationFields{integers: []string{"code"}, repeated: map[string]string{"details": "any"}}
	case "warning":
		return teardownOperationFields{repeated: map[string]string{"data": "leaf"}}
	}
	return teardownOperationFields{}
}

func teardownOperationNull(raw []byte) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }

func normalizeTeardownOperation(fields map[string]json.RawMessage, kind string) ([]byte, []byte, error) {
	shape := teardownOperationFieldsFor(kind)
	validation := make(map[string]json.RawMessage, len(fields))
	for key, value := range fields {
		validation[key] = value
	}
	remove := func(key string) { delete(fields, key); delete(validation, key) }
	for _, group := range []struct {
		keys   []string
		quoted bool
	}{{shape.integers, false}, {shape.quoted, true}} {
		for _, key := range group.keys {
			value, ok := fields[key]
			if !ok {
				continue
			}
			if teardownOperationNull(value) {
				remove(key)
				continue
			}
			text := string(bytes.TrimSpace(value))
			if len(text) > 0 && text[0] == '"' {
				if json.Unmarshal(value, &text) != nil {
					return nil, nil, errTeardown
				}
			}
			n, ok := new(big.Int).SetString(text, 10)
			if !ok {
				return nil, nil, errTeardown
			}
			text = n.String()
			if group.quoted {
				text = strconv.Quote(text)
			}
			fields[key] = json.RawMessage(text)
			// SDK integers do not narrow to the Go model's machine-width fields.
			// Preserve all digits; the existing domain compares recorded identity.
			delete(validation, key)
		}
	}
	for _, key := range shape.floating {
		value, ok := fields[key]
		if !ok {
			continue
		}
		if teardownOperationNull(value) {
			remove(key)
			continue
		}
		text := string(bytes.TrimSpace(value))
		if len(text) > 0 && text[0] == '"' {
			if json.Unmarshal(value, &text) != nil {
				return nil, nil, errTeardown
			}
		}
		n, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, nil, errTeardown
		}
		fields[key] = json.RawMessage(strconv.FormatFloat(n, 'g', -1, 64))
		validation[key] = fields[key]
	}
	for key, child := range shape.children {
		value, ok := fields[key]
		if !ok {
			continue
		}
		if teardownOperationNull(value) {
			remove(key)
			continue
		}
		normalized, valid, err := teardownOperationObject(value, child)
		if err != nil {
			return nil, nil, errTeardown
		}
		fields[key], validation[key] = normalized, valid
	}
	for key, child := range shape.repeated {
		value, ok := fields[key]
		if !ok {
			continue
		}
		if teardownOperationNull(value) {
			remove(key)
			continue
		}
		value = bytes.TrimSpace(value)
		var items []json.RawMessage
		// The SDK accepts a single message object as a one-element repeated field.
		if len(value) > 0 && value[0] == '{' {
			items = []json.RawMessage{value}
		} else if json.Unmarshal(value, &items) != nil {
			return nil, nil, errTeardown
		}
		if len(items) == 0 {
			remove(key)
			continue
		}
		checked := make([]json.RawMessage, len(items))
		for i, item := range items {
			normalized, valid, err := teardownOperationObject(item, child)
			if err != nil {
				return nil, nil, errTeardown
			}
			items[i], checked[i] = normalized, valid
		}
		normalized, err := json.Marshal(items)
		if err != nil {
			return nil, nil, errTeardown
		}
		valid, err := json.Marshal(checked)
		if err != nil {
			return nil, nil, errTeardown
		}
		fields[key], validation[key] = normalized, valid
	}
	for key, child := range shape.maps {
		value, ok := fields[key]
		if !ok {
			continue
		}
		if teardownOperationNull(value) || bytes.Equal(bytes.TrimSpace(value), []byte("[]")) {
			remove(key)
			continue
		}
		var entries map[string]json.RawMessage
		if json.Unmarshal(value, &entries) != nil || entries == nil {
			return nil, nil, errTeardown
		}
		checked := make(map[string]json.RawMessage, len(entries))
		for name, item := range entries {
			if child == "string" {
				var text *string
				if json.Unmarshal(item, &text) != nil {
					return nil, nil, errTeardown
				}
				checked[name] = item
				continue
			}
			normalized, valid, err := teardownOperationObject(item, child)
			if err != nil {
				return nil, nil, errTeardown
			}
			entries[name], checked[name] = normalized, valid
		}
		normalized, err := json.Marshal(entries)
		if err != nil {
			return nil, nil, errTeardown
		}
		valid, err := json.Marshal(checked)
		if err != nil {
			return nil, nil, errTeardown
		}
		fields[key], validation[key] = normalized, valid
	}
	normalized, err := json.Marshal(fields)
	if err != nil {
		return nil, nil, errTeardown
	}
	valid, err := json.Marshal(validation)
	if err != nil {
		return nil, nil, errTeardown
	}
	return normalized, valid, nil
}

func teardownOperationObject(raw []byte, kind string) ([]byte, []byte, error) {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, nil, errTeardown
	}
	if kind == "any" {
		// SDK JsonValue permits object null values but rejects null array entries.
		// Keep arbitrary detail fields and integer precision without Go interface{}.
		if !teardownOperationDetailValid(raw, false) {
			return nil, nil, errTeardown
		}
		return raw, raw, nil
	}
	return normalizeTeardownOperation(object, kind)
}

func teardownOperationDetailValid(raw []byte, arrayItem bool) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || (arrayItem && teardownOperationNull(raw)) {
		return false
	}
	switch raw[0] {
	case '{':
		var entries map[string]json.RawMessage
		if json.Unmarshal(raw, &entries) != nil {
			return false
		}
		for _, item := range entries {
			if !teardownOperationDetailValid(item, false) {
				return false
			}
		}
	case '[':
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) != nil {
			return false
		}
		for _, item := range entries {
			if !teardownOperationDetailValid(item, true) {
				return false
			}
		}
	}
	return true
}
