// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
)

// Preserve the mutation preparation's original projected policy representation
// and process output bound. Audit policy reads have a different, smaller limit.
func (c *ReadClient) readFreshProjectBindingDocument(ctx context.Context, common commandContext) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errIAMParse
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "host access project policy", iamProjectPolicyGetArguments(common).arguments)
	}
	target := googleProjectPolicyTarget{Identity: googleIdentityTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}, View: projectPolicyBindings}
	raw, err := c.googleIdentity.projectPolicyWithLimit(bounded, target, iamStdoutLimit)
	if err != nil {
		return nil, err
	}
	raw, err = legacyProjectPolicyJSON(raw)
	if err != nil || bounded.Err() != nil {
		return nil, errIAMParse
	}
	return raw, nil
}

// The legacy gcloud JSON printer sorts object keys, uses two-space indentation
// and emits Unicode without ASCII escaping. PriorPolicy is embedded in a saved
// target, so retain that representation rather than generated SDK field order.
func legacyProjectPolicyJSON(raw []byte) ([]byte, error) {
	var value map[string]any
	if decodeVersionJSON(raw, &value) != nil || value == nil {
		return nil, errIAMParse
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if encoder.Encode(value) != nil {
		return nil, errIAMParse
	}
	encoded := buffer.Bytes()
	// encoding/json always escapes these two printable JSON string characters.
	// Consume other escapes in pairs so literal backslash-u text stays literal.
	result := make([]byte, 0, len(encoded))
	for i := 0; i < len(encoded); {
		if encoded[i] == '\\' && i+1 < len(encoded) {
			if bytes.HasPrefix(encoded[i:], []byte(`\u2028`)) {
				result = append(result, []byte("\u2028")...)
				i += 6
				continue
			}
			if bytes.HasPrefix(encoded[i:], []byte(`\u2029`)) {
				result = append(result, []byte("\u2029")...)
				i += 6
				continue
			}
			result = append(result, encoded[i:i+2]...)
			i += 2
			continue
		}
		result = append(result, encoded[i])
		i++
	}
	if len(result) > iamStdoutLimit {
		return nil, errIAMParse
	}
	return result, nil
}
