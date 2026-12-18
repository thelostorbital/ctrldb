// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package bootreview

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

const trustedImageConstraint = "constraints/compute.trustedImageProjects"

type trustedImagePolicyWire struct {
	Constraint string `json:"constraint"`
	Version    int    `json:"version,omitempty"`
	ListPolicy struct {
		AllValues     string   `json:"allValues,omitempty"`
		AllowedValues []string `json:"allowedValues,omitempty"`
		DeniedValues  []string `json:"deniedValues,omitempty"`
	} `json:"listPolicy"`
}

// Effective policy is already resolved by the provider. Hierarchy expressions,
// unresolved inheritance, conditional/new policy versions and unknown fields
// are refused rather than interpreted as a permissive default.
// https://docs.cloud.google.com/resource-manager/reference/rest/v1/Policy
func CanonicalTrustedImagePolicy(raw []byte, publisher string) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, ErrInvalid }
	if !projectPattern.MatchString(publisher) || len(raw) == 0 || len(raw) > 64<<10 {
		return fail()
	}
	var wire trustedImagePolicyWire
	if strictJSON(raw, &wire) != nil || wire.Constraint != trustedImageConstraint || wire.Version != 0 {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail()
	}
	for k, v := range fields {
		if (k != "constraint" && k != "version" && k != "listPolicy") || bytes.Equal(v, []byte("null")) {
			return fail()
		}
	}
	var list map[string]json.RawMessage
	if json.Unmarshal(fields["listPolicy"], &list) != nil || len(list) == 0 {
		return fail()
	}
	for k, v := range list {
		if (k != "allValues" && k != "allowedValues" && k != "deniedValues") || bytes.Equal(v, []byte("null")) {
			return fail()
		}
	}
	policy := wire.ListPolicy
	if policy.AllValues == "ALLOW" || policy.AllValues == "DENY" {
		if len(list) != 1 || policy.AllValues != "ALLOW" {
			return fail()
		}
	} else {
		if policy.AllValues != "" && policy.AllValues != "ALL_VALUES_UNSPECIFIED" {
			return fail()
		}
		if len(policy.AllowedValues)+len(policy.DeniedValues) == 0 {
			return fail()
		}
		allowed := len(policy.AllowedValues) == 0
		for index, values := range [][]string{policy.AllowedValues, policy.DeniedValues} {
			seen := map[string]bool{}
			for _, v := range values {
				v = strings.TrimPrefix(v, "is:")
				if !strings.HasPrefix(v, "projects/") || !projectPattern.MatchString(strings.TrimPrefix(v, "projects/")) || seen[v] {
					return fail()
				}
				seen[v] = true
				if v == "projects/"+publisher {
					if index == 1 {
						return fail()
					}
					allowed = true
				}
			}
		}
		if !allowed {
			return fail()
		}
	}
	return json.Marshal(wire)
}

// strictJSON rejects duplicate keys before typed decoding, including nested
// policy rules. Canonical review inspection separately rejects alternate bytes.
func strictJSON(raw []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if inspectJSONValue(d, 0) != nil {
		return ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalid
	}
	return json.Unmarshal(raw, target)
}
func inspectJSONValue(d *json.Decoder, depth int) error {
	if depth > 32 {
		return ErrInvalid
	}
	token, err := d.Token()
	if err != nil {
		return ErrInvalid
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if delimiter != '{' && delimiter != '[' {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for d.More() {
		if delimiter == '{' {
			key, err := d.Token()
			if err != nil {
				return ErrInvalid
			}
			name, ok := key.(string)
			if !ok || seen[strings.ToLower(name)] {
				return ErrInvalid
			}
			seen[strings.ToLower(name)] = true
		}
		if inspectJSONValue(d, depth+1) != nil {
			return ErrInvalid
		}
	}
	end, err := d.Token()
	if err != nil || (delimiter == '{' && end != json.Delim('}')) || (delimiter == '[' && end != json.Delim(']')) {
		return ErrInvalid
	}
	return nil
}
