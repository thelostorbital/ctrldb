// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

func googleOSLoginProfileObject(raw []byte, allowed string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, googleOSLoginProfileFailure()
	}
	for key, value := range fields {
		if !slices.Contains(strings.Fields(allowed), key) {
			return nil, googleOSLoginProfileFailure()
		}
		// The SDK omits unset/null scalar fields before the existing domain parser.
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			delete(fields, key)
		}
	}
	return fields, nil
}
func googleOSLoginProfileJSON(raw []byte) ([]byte, error) {
	fields, err := googleOSLoginProfileObject(raw, "name posixAccounts")
	if err != nil {
		return nil, err
	}
	var name string
	if json.Unmarshal(fields["name"], &name) != nil {
		return nil, googleOSLoginProfileFailure()
	}
	var accounts []json.RawMessage
	if json.Unmarshal(fields["posixAccounts"], &accounts) != nil || len(accounts) != 1 {
		return nil, googleOSLoginProfileFailure()
	}
	account, err := googleOSLoginProfileObject(accounts[0], "accountId gecos gid homeDirectory name operatingSystemType primary shell systemId uid username")
	if err != nil {
		return nil, err
	}
	for key, value := range account {
		switch key {
		case "uid", "gid":
			text := string(bytes.TrimSpace(value))
			if strings.HasPrefix(text, `"`) {
				if json.Unmarshal(value, &text) != nil {
					return nil, googleOSLoginProfileFailure()
				}
			}
			n, err := strconv.ParseInt(text, 10, 64)
			if err != nil {
				return nil, googleOSLoginProfileFailure()
			}
			account[key], _ = json.Marshal(strconv.FormatInt(n, 10))
		case "primary":
			var primary bool
			if json.Unmarshal(value, &primary) != nil {
				return nil, googleOSLoginProfileFailure()
			}
		case "operatingSystemType":
			text := ""
			switch string(bytes.TrimSpace(value)) {
			case "1":
				text = "LINUX"
			case "2":
				text = "WINDOWS"
			default:
				if json.Unmarshal(value, &text) != nil {
					return nil, googleOSLoginProfileFailure()
				}
			}
			if text != "LINUX" {
				return nil, googleOSLoginProfileFailure()
			}
			account[key], _ = json.Marshal(text)
		default:
			var text string
			if json.Unmarshal(value, &text) != nil {
				return nil, googleOSLoginProfileFailure()
			}
		}
	}
	accounts[0], _ = json.Marshal(account)
	fields["posixAccounts"], _ = json.Marshal(accounts)
	normalized, err := json.Marshal(fields)
	if err != nil {
		return nil, googleOSLoginProfileFailure()
	}
	normalized, err = legacyProjectPolicyJSON(normalized)
	if err != nil {
		return nil, googleOSLoginProfileFailure()
	}
	// Validate the SDK-sized representation, not protobuf's default values or a
	// compact re-encoding that could silently widen the 64KiB domain bound.
	if _, _, err = parseOSLoginProfile(normalized); err != nil {
		return nil, googleOSLoginProfileFailure()
	}
	return normalized, nil
}
