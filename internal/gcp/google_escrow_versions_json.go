// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// Preserve the SDK's omission of null scalars and empty repeated fields, while
// rejecting unknown/aliased keys before the generated decoder can discard them.
func googleEscrowVersionObject(raw []byte, kind string) (map[string]json.RawMessage, error) {
	allowed := ""
	switch kind {
	case "page":
		allowed = "versions nextPageToken"
	case "version":
		allowed = "name createTime state etag clientSpecifiedPayloadChecksum replicationStatus destroyTime scheduledDestroyTime"
	case "replication":
		allowed = "automatic userManaged"
	case "managed":
		allowed = "replicas"
	case "replica":
		allowed = "location"
	case "automatic":
	default:
		return nil, errEscrowVersions
	}
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errEscrowVersions
	}
	for key, value := range fields {
		if !slices.Contains(strings.Fields(allowed), key) {
			return nil, errEscrowVersions
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			if kind == "page" {
				return nil, errEscrowVersions
			}
			delete(fields, key)
			continue
		}
		child := ""
		switch key {
		case "replicationStatus":
			child = "replication"
		case "userManaged":
			child = "managed"
		case "automatic":
			child = "automatic"
		case "replicas", "versions":
			var items []json.RawMessage
			if json.Unmarshal(value, &items) != nil {
				return nil, errEscrowVersions
			}
			if key == "replicas" {
				for i, item := range items {
					nested, err := googleEscrowVersionObject(item, "replica")
					if err != nil {
						return nil, errEscrowVersions
					}
					items[i], _ = json.Marshal(nested)
				}
			}
			if len(items) == 0 {
				delete(fields, key)
			} else {
				fields[key], _ = json.Marshal(items)
			}
		case "clientSpecifiedPayloadChecksum":
			var checksum bool
			if json.Unmarshal(value, &checksum) != nil {
				return nil, errEscrowVersions
			}
		case "state":
			state := ""
			switch string(bytes.TrimSpace(value)) {
			case "1":
				state = "ENABLED"
			case "2":
				state = "DISABLED"
			case "3":
				state = "DESTROYED"
			default:
				if json.Unmarshal(value, &state) != nil {
					return nil, errEscrowVersions
				}
			}
			if state != "ENABLED" && state != "DISABLED" && state != "DESTROYED" {
				return nil, errEscrowVersions
			}
			fields[key], _ = json.Marshal(state)
		default:
			var text string
			if json.Unmarshal(value, &text) != nil {
				return nil, errEscrowVersions
			}
		}
		if child != "" {
			nested, err := googleEscrowVersionObject(value, child)
			if err != nil {
				return nil, errEscrowVersions
			}
			fields[key], _ = json.Marshal(nested)
		}
	}
	return fields, nil
}

// Format each object through the existing SDK-compatible printer so Unicode
// separators and literal backslash escapes retain their original byte sizes.
func googleEscrowVersionListJSON(rows []json.RawMessage) ([]byte, error) {
	if len(rows) == 0 {
		return []byte("[]\n"), nil
	}
	var out bytes.Buffer
	out.WriteString("[\n")
	for i, row := range rows {
		pretty, err := legacyProjectPolicyJSON(row)
		if err != nil {
			return nil, errEscrowVersions
		}
		if i > 0 {
			out.WriteString(",\n")
		}
		out.WriteString("  ")
		out.Write(bytes.ReplaceAll(bytes.TrimSuffix(pretty, []byte("\n")), []byte("\n"), []byte("\n  ")))
		if int64(out.Len()) > readStdoutLimit {
			return nil, errEscrowVersions
		}
	}
	out.WriteString("\n]\n")
	if int64(out.Len()) > readStdoutLimit {
		return nil, errEscrowVersions
	}
	return out.Bytes(), nil
}
