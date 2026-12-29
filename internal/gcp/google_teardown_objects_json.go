// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf16"
)

func googleTeardownObjectsPageJSON(raw []byte) ([]json.RawMessage, string, error) {
	var page map[string]json.RawMessage
	if decodeVersionJSON(raw, &page) != nil || page == nil || !teardownObjectsValidSurrogates(raw) {
		return nil, "", errTeardown
	}
	for key := range page {
		if (strings.EqualFold(key, "items") && key != "items") || (strings.EqualFold(key, "nextPageToken") && key != "nextPageToken") {
			return nil, "", errTeardown
		}
	}
	token := ""
	if value, ok := page["nextPageToken"]; ok && !bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		if json.Unmarshal(value, &token) != nil {
			return nil, "", errTeardown
		}
	}
	var items []json.RawMessage
	if value, ok := page["items"]; ok && json.Unmarshal(value, &items) != nil {
		return nil, "", errTeardown
	}
	rows := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		normalized, err := teardownObjectJSON(item)
		if err != nil {
			return nil, "", errTeardown
		}
		rows = append(rows, normalized)
	}
	return rows, token, nil
}

func teardownObjectJSON(raw []byte) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	for _, key := range []string{"name", "generation", "size"} {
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
		if bytes.Equal(value, []byte("null")) {
			delete(fields, key)
			continue
		}
		text := string(value)
		if key == "name" || (len(text) > 0 && text[0] == '"') {
			if json.Unmarshal(value, &text) != nil {
				return nil, errTeardown
			}
		}
		if key != "name" {
			number, ok := new(big.Int).SetString(strings.TrimSpace(text), 10)
			if !ok {
				return nil, errTeardown
			}
			text = number.String()
		}
		var encoded bytes.Buffer
		encoder := json.NewEncoder(&encoded)
		encoder.SetEscapeHTML(false)
		if encoder.Encode(text) != nil {
			return nil, errTeardown
		}
		fields[key] = bytes.TrimSpace(encoded.Bytes())
	}
	// The SDK's json.dumps uses ASCII escapes, including surrogate pairs. These
	// bytes enter journal RawMessage fields, so preserve them for Unicode names.
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(fields) != nil {
		return nil, errTeardown
	}
	// Sort nested future fields too, without narrowing integer values.
	var value any
	if decodeVersionJSON(buffer.Bytes(), &value) != nil {
		return nil, errTeardown
	}
	buffer.Reset()
	if encoder.Encode(value) != nil {
		return nil, errTeardown
	}
	var ascii strings.Builder
	for _, r := range string(bytes.TrimSpace(buffer.Bytes())) {
		if r < 127 {
			ascii.WriteByte(byte(r))
			continue
		}
		if r <= 0xffff {
			fmt.Fprintf(&ascii, `\u%04x`, r)
			continue
		}
		high, low := utf16.EncodeRune(r)
		fmt.Fprintf(&ascii, `\u%04x\u%04x`, high, low)
	}
	return json.RawMessage(ascii.String()), nil
}

// encoding/json replaces lone UTF-16 surrogates. Reject them before decoding
// instead of silently changing an object name or continuation token.
func teardownObjectsValidSurrogates(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return false
		}
		if raw[i+1] != 'u' {
			i++
			continue
		}
		if i+6 > len(raw) {
			return false
		}
		code, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		if err != nil {
			return false
		}
		i += 5
		if code >= 0xdc00 && code <= 0xdfff {
			return false
		}
		if code < 0xd800 || code > 0xdbff {
			continue
		}
		if i+7 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}

// Count the legacy json.dumps separators without treating punctuation inside
// object names as separators. Includes the process envelope and final newline.
func teardownObjectsLegacySize(row []byte) int {
	size := len(row)
	quoted := false
	for i := 0; i < len(row); i++ {
		if row[i] == '\\' {
			i++
			continue
		}
		if row[i] == '"' {
			quoted = !quoted
			continue
		}
		if !quoted && (row[i] == ',' || row[i] == ':') {
			size++
		}
	}
	return size
}
