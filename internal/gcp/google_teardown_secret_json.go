// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
)

// The SDK serialized the entire Secret metadata message, including future
// fields. Normalize only known fields; do not round-trip through the generated
// Go struct, which discards unknown fields and optional zero values.
func googleTeardownSecretJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	normalized, err := normalizeTeardownSecret(fields, "secret")
	if err != nil || int64(len(normalized)) > readStdoutLimit {
		return nil, errTeardown
	}
	return normalized, nil
}

// These are the Secret v1 metadata shapes, not secret-version payloads. Maps
// have literal keys; unknown messages retain their original JSON values.
func teardownSecretFields(kind string) map[string]string {
	switch kind {
	case "secret":
		return map[string]string{"name": "string", "createTime": "string", "etag": "string", "expireTime": "string", "ttl": "string", "versionDestroyTtl": "string", "annotations": "map:string", "labels": "map:string", "tags": "map:string", "versionAliases": "map:integer", "customerManagedEncryption": "encryption", "policyMember": "member", "replication": "replication", "rotation": "rotation", "topics": "list:topic", "secretType": "enum:secret"}
	case "encryption":
		return map[string]string{"kmsKeyName": "string"}
	case "member":
		return map[string]string{"iamPolicyNamePrincipal": "string", "iamPolicyUidPrincipal": "string"}
	case "replication":
		return map[string]string{"automatic": "automatic", "userManaged": "userManaged"}
	case "automatic":
		return map[string]string{"customerManagedEncryption": "encryption"}
	case "userManaged":
		return map[string]string{"replicas": "list:replica"}
	case "replica":
		return map[string]string{"location": "string", "customerManagedEncryption": "encryption"}
	case "rotation":
		return map[string]string{"nextRotationTime": "string", "rotationPeriod": "string", "managedRotationStatus": "managed"}
	case "managed":
		return map[string]string{"state": "enum:managed", "error": "status"}
	case "status":
		return map[string]string{"code": "integer", "message": "string", "details": "list:detail"}
	case "topic":
		return map[string]string{"name": "string"}
	}
	return nil
}

func normalizeTeardownSecret(fields map[string]json.RawMessage, kind string) ([]byte, error) {
	for key, shape := range teardownSecretFields(kind) {
		value, ok := fields[key]
		if !ok {
			continue
		}
		value = bytes.TrimSpace(value)
		if bytes.Equal(value, []byte("null")) && !strings.HasPrefix(shape, "enum:") {
			delete(fields, key)
			continue
		}
		if strings.HasPrefix(shape, "list:") {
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
				normalized, err := teardownSecretValue(item, strings.TrimPrefix(shape, "list:"))
				if err != nil {
					return nil, errTeardown
				}
				items[i] = normalized
			}
			fields[key], _ = json.Marshal(items)
			continue
		}
		normalized, err := teardownSecretValue(value, shape)
		if err != nil {
			return nil, errTeardown
		}
		fields[key] = normalized
	}
	return json.Marshal(fields)
}

func teardownSecretValue(value json.RawMessage, shape string) (json.RawMessage, error) {
	value = bytes.TrimSpace(value)
	switch {
	case shape == "string":
		var text string
		if bytes.Equal(value, []byte("null")) || json.Unmarshal(value, &text) != nil {
			return nil, errTeardown
		}
		return json.RawMessage(strconv.Quote(text)), nil
	case shape == "integer":
		return teardownSecretInteger(value, false)
	case strings.HasPrefix(shape, "enum:"):
		return teardownSecretEnum(value, strings.TrimPrefix(shape, "enum:"))
	case strings.HasPrefix(shape, "map:"):
		var entries map[string]json.RawMessage
		if json.Unmarshal(value, &entries) != nil || entries == nil {
			return nil, errTeardown
		}
		for key, item := range entries {
			var normalized json.RawMessage
			var err error
			if shape == "map:integer" {
				normalized, err = teardownSecretInteger(item, true)
			} else if bytes.Equal(bytes.TrimSpace(item), []byte("null")) {
				// SDK map string values retain explicit null, unlike ordinary fields.
				normalized = json.RawMessage("null")
			} else {
				normalized, err = teardownSecretValue(item, "string")
			}
			if err != nil {
				return nil, errTeardown
			}
			entries[key] = normalized
		}
		return json.Marshal(entries)
	default:
		var fields map[string]json.RawMessage
		if json.Unmarshal(value, &fields) != nil || fields == nil {
			return nil, errTeardown
		}
		return normalizeTeardownSecret(fields, shape)
	}
}

func teardownSecretInteger(value json.RawMessage, quoted bool) (json.RawMessage, error) {
	text := string(bytes.TrimSpace(value))
	if len(text) > 0 && text[0] == '"' {
		if json.Unmarshal(value, &text) != nil {
			return nil, errTeardown
		}
	}
	n, ok := new(big.Int).SetString(text, 10)
	if !ok {
		return nil, errTeardown
	}
	text = n.String()
	if quoted {
		text = strconv.Quote(text)
	}
	return json.RawMessage(text), nil
}

func teardownSecretEnum(value json.RawMessage, kind string) (json.RawMessage, error) {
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
	// Protorpc retains unknown numeric enum values without narrowing their width.
	n, ok := new(big.Int).SetString(string(value), 10)
	if !ok || n.Sign() == 0 {
		return nil, errTeardown
	}
	names := map[string]string{"1": "CLOUD_SQL_DB_CREDENTIALS", "2": "ACCESS_KEY", "3": "CERTIFICATE", "4": "OTHER_DB_CREDENTIALS", "5": "OTHER"}
	if kind == "managed" {
		names = map[string]string{"1": "ACTIVE", "2": "INACTIVE"}
	}
	if name, ok := names[n.String()]; ok {
		return json.RawMessage(strconv.Quote(name)), nil
	}
	return json.RawMessage(n.String()), nil
}
