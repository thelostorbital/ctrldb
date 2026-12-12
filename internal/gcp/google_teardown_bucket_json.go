// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// Preserve the SDK representation of the selected bucket fields. In particular,
// generation is not metageneration, and neither may pass through float64.
func googleTeardownBucketJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	out, err := normalizeTeardownBucket(fields, "bucket")
	if err != nil || int64(len(out)) > readStdoutLimit {
		return nil, errTeardown
	}
	return out, nil
}

func normalizeTeardownBucket(fields map[string]json.RawMessage, kind string) ([]byte, error) {
	shapes := map[string]string{"id": "string", "name": "string", "projectNumber": "integer", "generation": "integer", "metageneration": "integer", "timeCreated": "time", "location": "string", "softDeletePolicy": "softDeletePolicy", "versioning": "versioning"}
	switch kind {
	case "softDeletePolicy":
		shapes = map[string]string{"effectiveTime": "time", "retentionDurationSeconds": "integer"}
	case "versioning":
		shapes = map[string]string{"enabled": "boolean"}
	}
	for key, shape := range shapes {
		value, ok := fields[key]
		if !ok {
			continue
		}
		value = bytes.TrimSpace(value)
		if bytes.Equal(value, []byte("null")) {
			delete(fields, key)
			continue
		}
		var err error
		switch shape {
		case "string", "time":
			var text string
			if json.Unmarshal(value, &text) != nil {
				return nil, errTeardown
			}
			if shape == "time" {
				text, err = teardownBucketTime(text)
			}
			fields[key] = json.RawMessage(strconv.Quote(text))
		case "boolean":
			if !bytes.Equal(value, []byte("true")) && !bytes.Equal(value, []byte("false")) {
				return nil, errTeardown
			}
		case "integer":
			text := string(value)
			if len(text) > 0 && text[0] == '"' {
				if json.Unmarshal(value, &text) != nil {
					return nil, errTeardown
				}
			}
			n, ok := new(big.Int).SetString(strings.TrimSpace(text), 10)
			if !ok {
				return nil, errTeardown
			}
			fields[key] = json.RawMessage(strconv.Quote(n.String()))
		default:
			var nested map[string]json.RawMessage
			if json.Unmarshal(value, &nested) != nil || nested == nil {
				return nil, errTeardown
			}
			fields[key], err = normalizeTeardownBucket(nested, shape)
		}
		if err != nil {
			return nil, errTeardown
		}
	}
	return json.Marshal(fields)
}

func teardownBucketTime(text string) (string, error) {
	// Apitools emits a warning when truncating more than six fractional digits.
	// The existing process caller rejects stderr, so that remains a failure.
	if strings.Contains(text, ",") {
		return "", errTeardown
	}
	if dot := strings.IndexByte(text, '.'); dot >= 0 {
		end := dot + 1
		for end < len(text) && text[end] >= '0' && text[end] <= '9' {
			end++
		}
		if end-dot-1 > 6 {
			return "", errTeardown
		}
	}
	text = strings.ToUpper(text)
	stamp, err := time.Parse(time.RFC3339Nano, text)
	zoned := err == nil
	if !zoned {
		stamp, err = time.Parse("2006-01-02T15:04:05", text)
	}
	if err != nil || stamp.Year() == 0 {
		return "", errTeardown
	}
	_, offset := stamp.Zone()
	if offset <= -24*60*60 || offset >= 24*60*60 {
		return "", errTeardown
	}
	layout := "2006-01-02T15:04:05"
	if stamp.Nanosecond() != 0 {
		layout += ".000000"
	}
	if zoned {
		layout += "-07:00"
	}
	return stamp.Format(layout), nil
}
