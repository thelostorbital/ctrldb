// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"encoding/json"
	"io"
	"strings"
)

// GCE's recursive disk metadata is a single attachment observation. Read exact
// keys and token types so duplicate/unknown keys, null and numeric coercions
// cannot silently change the intended attachment. The supported shape has one
// boot disk (index 0) and one writable persistent data disk (index 1).
// This never authorizes formatting, mounting, mutation or name-based deletion.
// https://cloud.google.com/compute/docs/metadata/querying-metadata
func matchesAttachments(data string, request Request) bool {
	if len(data) == 0 || len(data) > 4096 {
		return false
	}
	decoder := json.NewDecoder(strings.NewReader(data))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('[') {
		return false
	}
	names := [2]string{}
	for count := 0; count < 2; count++ {
		fields, ok := attachmentFields(decoder)
		// Balanced PD metadata reports PERSISTENT-BALANCED, rather than the
		// generic PERSISTENT value. Keep an exact allowlist: a shared prefix
		// does not establish that an unknown disk type is supported.
		if !ok || fields["mode"] != "READ_WRITE" || (fields["type"] != "PERSISTENT" && fields["type"] != "PERSISTENT-BALANCED") || fields["interface"] != "SCSI" {
			return false
		}
		var index int
		switch fields["index"] {
		case "0":
			index = 0
		case "1":
			index = 1
		default:
			return false
		}
		if names[index] != "" || !devicePattern.MatchString(fields["deviceName"]) {
			return false
		}
		names[index] = fields["deviceName"]
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim(']') {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	return names[0] == request.BootDevice && names[1] == request.DataDevice && names[0] != names[1]
}
func attachmentFields(decoder *json.Decoder) (map[string]string, bool) {
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]string, 5)
	for count := 0; count < 5; count++ {
		token, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		key, ok := token.(string)
		if !ok {
			return nil, false
		}
		if _, seen := fields[key]; seen {
			return nil, false
		}
		value, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		switch key {
		case "deviceName", "mode", "type", "interface":
			text, ok := value.(string)
			if !ok {
				return nil, false
			}
			fields[key] = text
		case "index":
			number, ok := value.(json.Number)
			if !ok {
				return nil, false
			}
			fields[key] = string(number)
		default:
			return nil, false
		}
	}
	token, err = decoder.Token()
	return fields, err == nil && token == json.Delim('}')
}
