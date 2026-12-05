// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strconv"

	computejson "google.golang.org/api/compute/v1"
)

// Normalize only the SDK Instance schema. Preserve unknown fields and explicit
// false booleans: the domain, not protobuf defaults, decides whether VM/disk
// protection evidence is present. Provider resource JSON is not hashed or saved.
func googleTeardownInstanceJSON(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, errTeardown
	}
	text := string(bytes.TrimSpace(fields["id"]))
	if len(text) > 0 && text[0] == '"' {
		if json.Unmarshal(fields["id"], &text) != nil {
			return nil, errTeardown
		}
	}
	id, err := strconv.ParseUint(text, 10, 64)
	if err != nil || id == 0 {
		return nil, errTeardown
	}
	fields["id"] = json.RawMessage(strconv.Quote(strconv.FormatUint(id, 10)))
	normalized, validation, err := normalizeTeardownInstance(fields, "")
	var wire computejson.Instance
	if err != nil || int64(len(normalized)) > readStdoutLimit || json.Unmarshal(validation, &wire) != nil || wire.Id == 0 || !networkNamePattern.MatchString(wire.Name) {
		return nil, errTeardown
	}
	return normalized, nil
}

type teardownInstanceFields struct {
	repeated, integers, quotedIntegers, bytes, maps []string
	children                                        map[string]string
}

// Pinned SDK Instance field paths. Map implementation details such as
// additionalProperties are not provider arrays. This schema is only for this
// full-resource observation; it does not select an API, identity or mutation.
func teardownInstanceFieldsFor(path string) teardownInstanceFields {
	switch path {
	case "":
		return teardownInstanceFields{
			repeated: []string{"disks", "guestAccelerators", "networkInterfaces", "resourcePolicies", "serviceAccounts"},
			bytes:    []string{"fingerprint", "labelFingerprint"},
			maps:     []string{"labels"},
			children: map[string]string{"advancedMachineFeatures": "advancedMachineFeatures", "disks": "disks[]", "guestAccelerators": "guestAccelerators[]", "metadata": "metadata", "networkInterfaces": "networkInterfaces[]", "params": "params", "reservationAffinity": "reservationAffinity", "resourceStatus": "resourceStatus", "scheduling": "scheduling", "serviceAccounts": "serviceAccounts[]", "tags": "tags"},
		}
	case "advancedMachineFeatures":
		return teardownInstanceFields{
			integers: []string{"threadsPerCore", "visibleCoreCount"},
		}
	case "disks[]":
		return teardownInstanceFields{
			repeated:       []string{"guestOsFeatures", "licenses"},
			integers:       []string{"index"},
			quotedIntegers: []string{"diskSizeGb"},
			children:       map[string]string{"initializeParams": "disks[].initializeParams", "shieldedInstanceInitialState": "disks[].shieldedInstanceInitialState"},
		}
	case "disks[].initializeParams":
		return teardownInstanceFields{
			repeated:       []string{"licenses", "replicaZones", "resourcePolicies"},
			quotedIntegers: []string{"diskSizeGb", "provisionedIops", "provisionedThroughput"},
			maps:           []string{"labels", "resourceManagerTags"},
		}
	case "disks[].shieldedInstanceInitialState":
		return teardownInstanceFields{
			repeated: []string{"dbs", "dbxs", "keks"},
			children: map[string]string{"dbs": "disks[].shieldedInstanceInitialState.dbs[]", "dbxs": "disks[].shieldedInstanceInitialState.dbxs[]", "keks": "disks[].shieldedInstanceInitialState.keks[]", "pk": "disks[].shieldedInstanceInitialState.pk"},
		}
	case "disks[].shieldedInstanceInitialState.dbs[]":
		return teardownInstanceFields{
			bytes: []string{"content"},
		}
	case "disks[].shieldedInstanceInitialState.dbxs[]":
		return teardownInstanceFields{
			bytes: []string{"content"},
		}
	case "disks[].shieldedInstanceInitialState.keks[]":
		return teardownInstanceFields{
			bytes: []string{"content"},
		}
	case "disks[].shieldedInstanceInitialState.pk":
		return teardownInstanceFields{
			bytes: []string{"content"},
		}
	case "guestAccelerators[]":
		return teardownInstanceFields{
			integers: []string{"acceleratorCount"},
		}
	case "metadata":
		return teardownInstanceFields{
			repeated: []string{"items"},
			bytes:    []string{"fingerprint"},
		}
	case "networkInterfaces[]":
		return teardownInstanceFields{
			repeated: []string{"accessConfigs", "aliasIpRanges", "aliasIpv6Ranges", "ipv6AccessConfigs"},
			integers: []string{"internalIpv6PrefixLength", "queueCount", "vlan"},
			bytes:    []string{"fingerprint"},
			children: map[string]string{"accessConfigs": "networkInterfaces[].accessConfigs[]", "ipv6AccessConfigs": "networkInterfaces[].ipv6AccessConfigs[]"},
		}
	case "networkInterfaces[].accessConfigs[]":
		return teardownInstanceFields{
			integers: []string{"externalIpv6PrefixLength"},
		}
	case "networkInterfaces[].ipv6AccessConfigs[]":
		return teardownInstanceFields{
			integers: []string{"externalIpv6PrefixLength"},
		}
	case "params":
		return teardownInstanceFields{
			maps:     []string{"resourceManagerTags"},
			children: map[string]string{"requestValidForDuration": "params.requestValidForDuration"},
		}
	case "params.requestValidForDuration":
		return teardownInstanceFields{
			integers:       []string{"nanos"},
			quotedIntegers: []string{"seconds"},
		}
	case "reservationAffinity":
		return teardownInstanceFields{
			repeated: []string{"values"},
		}
	case "resourceStatus":
		return teardownInstanceFields{
			children: map[string]string{"physicalHostTopology": "resourceStatus.physicalHostTopology", "scheduling": "resourceStatus.scheduling", "shutdownDetails": "resourceStatus.shutdownDetails", "upcomingMaintenance": "resourceStatus.upcomingMaintenance"},
		}
	case "resourceStatus.physicalHostTopology":
		return teardownInstanceFields{
			children: map[string]string{"additionalAttributes": "resourceStatus.physicalHostTopology.additionalAttributes"},
		}
	case "resourceStatus.physicalHostTopology.additionalAttributes":
		return teardownInstanceFields{
			maps: []string{"acceleratorTopologyIds"},
		}
	case "resourceStatus.scheduling":
		return teardownInstanceFields{
			integers: []string{"availabilityDomain"},
		}
	case "resourceStatus.shutdownDetails":
		return teardownInstanceFields{
			children: map[string]string{"maxDuration": "resourceStatus.shutdownDetails.maxDuration"},
		}
	case "resourceStatus.shutdownDetails.maxDuration":
		return teardownInstanceFields{
			integers:       []string{"nanos"},
			quotedIntegers: []string{"seconds"},
		}
	case "resourceStatus.upcomingMaintenance":
		return teardownInstanceFields{
			repeated: []string{"maintenanceReasons"},
		}
	case "scheduling":
		return teardownInstanceFields{
			repeated: []string{"nodeAffinities"},
			integers: []string{"availabilityDomain", "hostErrorTimeoutSeconds", "minNodeCpus"},
			children: map[string]string{"gracefulShutdown": "scheduling.gracefulShutdown", "localSsdRecoveryTimeout": "scheduling.localSsdRecoveryTimeout", "maxRunDuration": "scheduling.maxRunDuration", "nodeAffinities": "scheduling.nodeAffinities[]", "preemptionNoticeDuration": "scheduling.preemptionNoticeDuration"},
		}
	case "scheduling.gracefulShutdown":
		return teardownInstanceFields{
			children: map[string]string{"maxDuration": "scheduling.gracefulShutdown.maxDuration"},
		}
	case "scheduling.gracefulShutdown.maxDuration":
		return teardownInstanceFields{
			integers:       []string{"nanos"},
			quotedIntegers: []string{"seconds"},
		}
	case "scheduling.localSsdRecoveryTimeout":
		return teardownInstanceFields{
			integers:       []string{"nanos"},
			quotedIntegers: []string{"seconds"},
		}
	case "scheduling.maxRunDuration":
		return teardownInstanceFields{
			integers:       []string{"nanos"},
			quotedIntegers: []string{"seconds"},
		}
	case "scheduling.nodeAffinities[]":
		return teardownInstanceFields{
			repeated: []string{"values"},
		}
	case "scheduling.preemptionNoticeDuration":
		return teardownInstanceFields{
			integers:       []string{"nanos"},
			quotedIntegers: []string{"seconds"},
		}
	case "serviceAccounts[]":
		return teardownInstanceFields{
			repeated: []string{"scopes"},
		}
	case "tags":
		return teardownInstanceFields{
			repeated: []string{"items"},
			bytes:    []string{"fingerprint"},
		}
	}
	return teardownInstanceFields{}
}

func normalizeTeardownInstance(fields map[string]json.RawMessage, path string) ([]byte, []byte, error) {
	shape := teardownInstanceFieldsFor(path)
	validation := make(map[string]json.RawMessage, len(fields))
	for key, value := range fields {
		validation[key] = value
	}
	remove := func(key string) { delete(fields, key); delete(validation, key) }
	for _, group := range []struct {
		keys   []string
		quoted bool
	}{{shape.integers, false}, {shape.quotedIntegers, true}} {
		for _, key := range group.keys {
			value, ok := fields[key]
			if !ok {
				continue
			}
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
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
			// Already validated losslessly. SDK optional integers can exceed the Go
			// model's storage width; do not narrow them merely for structural checking.
			delete(validation, key)
		}
	}
	for _, key := range shape.bytes {
		value, ok := fields[key]
		if !ok {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			remove(key)
			continue
		}
		var text string
		if json.Unmarshal(value, &text) != nil {
			return nil, nil, errTeardown
		}
		decoded, err := base64.URLEncoding.DecodeString(text)
		if err != nil {
			decoded, err = base64.StdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil, nil, errTeardown
		}
		value = json.RawMessage(strconv.Quote(base64.URLEncoding.EncodeToString(decoded)))
		fields[key], validation[key] = value, value
	}
	for _, key := range shape.maps {
		value, ok := fields[key]
		if !ok {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || bytes.Equal(bytes.TrimSpace(value), []byte("[]")) {
			remove(key)
		}
	}
	repeated := map[string]bool{}
	for _, key := range shape.repeated {
		repeated[key] = true
		value, ok := fields[key]
		if !ok {
			continue
		}
		// This repeated enum differs from the SDK's repeated message/string
		// fields: an explicit null list fails decoding instead of being omitted.
		if path == "resourceStatus.upcomingMaintenance" && key == "maintenanceReasons" && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, nil, errTeardown
		}
		var items []json.RawMessage
		if json.Unmarshal(value, &items) != nil {
			return nil, nil, errTeardown
		}
		if len(items) == 0 {
			remove(key)
			continue
		}
		checked := make([]json.RawMessage, len(items))
		for i, item := range items {
			if bytes.Equal(bytes.TrimSpace(item), []byte("null")) {
				return nil, nil, errTeardown
			}
			checked[i] = item
			if child, ok := shape.children[key]; ok {
				var object map[string]json.RawMessage
				if json.Unmarshal(item, &object) != nil || object == nil {
					return nil, nil, errTeardown
				}
				normalized, valid, err := normalizeTeardownInstance(object, child)
				if err != nil {
					return nil, nil, errTeardown
				}
				items[i], checked[i] = normalized, valid
			}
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
	for key, child := range shape.children {
		if repeated[key] {
			continue
		}
		value, ok := fields[key]
		if !ok {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			remove(key)
			continue
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(value, &object) != nil || object == nil {
			return nil, nil, errTeardown
		}
		normalized, valid, err := normalizeTeardownInstance(object, child)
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
