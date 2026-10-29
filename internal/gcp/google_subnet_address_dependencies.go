// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

const googleSubnetAddressDependenciesProjection = "items/*(addresses(id,subnetwork),warning(code)),nextPageToken,warning(code),unreachables"

type googleAddressDependenciesProcessError struct{ error }

func (e *googleAddressDependenciesProcessError) Unwrap() error { return e.error }

func (client *NetworkClient) readSubnetAddressDependencies(ctx context.Context, expected expectedNetworkResource) ([]byte, error) {
	source := "subnet dependencies"
	if client == nil || ctx == nil || ctx.Err() != nil || client.commandTimeout <= 0 || client.commandTimeout > networkStepTimeout {
		return nil, networkError(NetworkFailureProcess, source)
	}
	if client.googleIdentity == nil {
		return client.run(ctx, globalArguments(expected.command, "compute", "addresses", "list", "--format=json(id,subnetwork)"), source)
	}
	bounded, cancel := context.WithTimeout(ctx, client.commandTimeout)
	defer cancel()
	target := googleIdentityTarget{Account: expected.command.account, Project: expected.command.project, ProjectNumber: expected.command.projectNumber}
	identity, err := client.googleIdentity.Read(bounded, target)
	if err != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	target.ProjectNumber = identity.ProjectNumber
	raw, err := client.googleIdentity.selectedAddresses(bounded, target, true)
	if err != nil {
		var process *googleAddressDependenciesProcessError
		var read *ReadError
		if bounded.Err() == nil && !errors.As(err, &process) && errors.As(err, &read) && read.kind == ReadFailureSchema {
			return nil, networkError(NetworkFailureSchema, "subnet dependency inventory")
		}
		return nil, networkError(NetworkFailureProcess, source)
	}
	final, err := client.googleIdentity.Read(bounded, target)
	if err != nil || final != identity || bounded.Err() != nil {
		return nil, networkError(NetworkFailureProcess, source)
	}
	return raw, nil
}

// Preserve every id/subnetwork row for the unchanged cleanup parser. Addresses
// without a subnet reference are valid; a missing id must not disappear.
func parseGoogleSubnetAddressDependencies(raw []byte) ([]json.RawMessage, bool) {
	var page struct {
		Items map[string]*struct {
			Addresses []json.RawMessage     `json:"addresses"`
			Warning   *googleAddressWarning `json:"warning"`
		} `json:"items"`
		NextPageToken string                `json:"nextPageToken"`
		Warning       *googleAddressWarning `json:"warning"`
		Unreachables  []string              `json:"unreachables"`
	}
	var tree map[string]any
	if decodeNetworkProviderJSON(raw, &page) != nil || len(page.Unreachables) != 0 || json.Unmarshal(raw, &tree) != nil || tree == nil || !validGoogleSubnetAddressDependencyKeys(tree) {
		return nil, false
	}
	values := make([]json.RawMessage, 0)
	for scope, group := range page.Items {
		if group == nil {
			return nil, false
		}
		if scope != "global" {
			parts := strings.Split(scope, "/")
			if len(parts) != 2 || (parts[0] != "regions" && parts[0] != "zones") || !networkNamePattern.MatchString(parts[1]) {
				return nil, false
			}
			if parts[0] == "zones" && (len(group.Addresses) != 0 || group.Warning == nil || group.Warning.Code != "NO_RESULTS_ON_PAGE") {
				return nil, false
			}
		}
		if group.Warning != nil && (group.Warning.Code != "NO_RESULTS_ON_PAGE" || len(group.Addresses) != 0) {
			return nil, false
		}
		for _, rawRow := range group.Addresses {
			var row struct {
				ID         string `json:"id"`
				Subnetwork string `json:"subnetwork"`
			}
			if decodeNetworkProviderJSON(rawRow, &row) != nil {
				return nil, false
			}
			values = append(values, rawRow)
		}
	}
	return values, page.Warning == nil || (page.Warning.Code == "NO_RESULTS_ON_PAGE" && len(values) == 0)
}

func validGoogleSubnetAddressDependencyKeys(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch key {
			case "items", "nextPageToken", "warning", "unreachables", "addresses", "id", "code", "subnetwork", "global":
			default:
				parts := strings.Split(key, "/")
				if len(parts) != 2 || (parts[0] != "regions" && parts[0] != "zones") || !networkNamePattern.MatchString(parts[1]) {
					return false
				}
			}
			if !validGoogleSubnetAddressDependencyKeys(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !validGoogleSubnetAddressDependencyKeys(child) {
				return false
			}
		}
	}
	return true
}
