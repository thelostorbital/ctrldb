// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const teardownDeleteResponseLimit = 128 << 10

// Mutation responses enter RawMessage journals. Match the SDK's sorted, ASCII
// JSON (including its separators and trailing process newline), not protobuf
// JSON or the read-only operation projection.
func teardownDeleteSDKJSON(raw []byte) ([]byte, error) {
	var value any
	if decodeVersionJSON(raw, &value) != nil {
		return nil, errTeardown
	}
	var out bytes.Buffer
	if err := appendTeardownDeleteJSON(&out, value); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	if out.Len() > teardownDeleteResponseLimit {
		return nil, errTeardown
	}
	return out.Bytes(), nil
}

func appendTeardownDeleteJSON(out *bytes.Buffer, value any) error {
	if out.Len() > teardownDeleteResponseLimit {
		return errTeardown
	}
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case string:
		appendTeardownDeleteString(out, v)
	case json.Number:
		text := v.String()
		if strings.ContainsAny(text, ".eE") {
			number, err := strconv.ParseFloat(text, 64)
			if err != nil || math.IsNaN(number) || math.IsInf(number, 0) {
				return errTeardown
			}
			out.Write(teardownAlertPolicyDouble(number))
		} else {
			number, ok := new(big.Int).SetString(text, 10)
			if !ok {
				return errTeardown
			}
			out.WriteString(number.String())
		}
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteString(", ")
			}
			if err := appendTeardownDeleteJSON(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteString(", ")
			}
			appendTeardownDeleteString(out, key)
			out.WriteString(": ")
			if err := appendTeardownDeleteJSON(out, v[key]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return errTeardown
	}
	if out.Len() > teardownDeleteResponseLimit {
		return errTeardown
	}
	return nil
}

func appendTeardownDeleteString(out *bytes.Buffer, text string) {
	const hex = "0123456789abcdef"
	escape := func(r rune) {
		out.WriteString(`\u`)
		for shift := 12; shift >= 0; shift -= 4 {
			out.WriteByte(hex[(r>>shift)&15])
		}
	}
	out.WriteByte('"')
	for _, r := range text {
		switch r {
		case '"', '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r < 32 || r >= 127 {
				if r > 0xffff {
					high, low := utf16.EncodeRune(r)
					escape(high)
					escape(low)
				} else {
					escape(r)
				}
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
}
