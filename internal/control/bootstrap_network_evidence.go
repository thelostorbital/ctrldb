// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"strconv"
	"strings"
	"time"
)

// BootstrapNetworkCreationV1 preserves provider creation evidence inside the
// immutable phase result. It does not authorize deletion or establish that a
// resource observed later is the same incarnation. Missing route evidence is
// retained only on a failed network operation, for manual investigation.
// Firewalls and regional routers carry insertion evidence without routes.
type BootstrapNetworkCreationV1 struct {
	IncarnationID string                    `json:"incarnationId"`
	CreationTime  time.Time                 `json:"creationTime"`
	OperationID   string                    `json:"operationId"`
	OperationName string                    `json:"operationName"`
	InsertTime    time.Time                 `json:"insertTime"`
	EndTime       time.Time                 `json:"endTime"`
	Routes        []BootstrapNetworkRouteV1 `json:"routes,omitempty"`
}

type BootstrapNetworkRouteV1 struct {
	IncarnationID string    `json:"incarnationId"`
	Name          string    `json:"name"`
	ProviderID    string    `json:"providerId"`
	CreationTime  time.Time `json:"creationTime"`
}

func validComputeIncarnation(value string) bool {
	id, err := strconv.ParseUint(value, 10, 64)
	return err == nil && id != 0 && strconv.FormatUint(id, 10) == value
}

func validComputeName(value string) bool {
	if len(value) < 1 || len(value) > 63 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-':
		default:
			return false
		}
	}
	return value[len(value)-1] != '-'
}

func validNetworkCreation(resource BootstrapResultResourceV1, project string, recordedAt time.Time) bool {
	evidence := resource.NetworkCreation
	if evidence == nil {
		return true // Older records remain readable, but carry no creation proof.
	}
	prefix := "projects/" + project + "/global/"
	collection := "networks/"
	firewall := strings.HasPrefix(resource.ProviderID, prefix+"firewalls/")
	if firewall {
		collection = "firewalls/"
	}
	name := strings.TrimPrefix(resource.ProviderID, prefix+collection)
	validResource := validComputeName(name) && resource.ProviderID == prefix+collection+name
	router := false
	parts := strings.Split(resource.ProviderID, "/")
	if len(parts) == 6 && parts[0] == "projects" && parts[1] == project && parts[2] == "regions" && validComputeName(parts[3]) && (parts[4] == "subnetworks" || parts[4] == "routers") && validComputeName(parts[5]) {
		validResource = true
		router = parts[4] == "routers"
	}
	if !validResource ||
		(resource.Outcome != ResultCreated && resource.Outcome != ResultUnknown) ||
		!validComputeIncarnation(evidence.IncarnationID) || !validComputeIncarnation(evidence.OperationID) ||
		!validComputeName(evidence.OperationName) || !strings.HasPrefix(evidence.OperationName, "operation-") ||
		!validUTC(evidence.CreationTime) || !validUTC(evidence.InsertTime) || !validUTC(evidence.EndTime) ||
		evidence.EndTime.Before(evidence.InsertTime) || evidence.EndTime.Before(evidence.CreationTime) ||
		evidence.EndTime.After(recordedAt) || len(evidence.Routes) > 1 ||
		((firewall || router) && len(evidence.Routes) != 0) ||
		(!firewall && !router && resource.Outcome == ResultCreated && len(evidence.Routes) != 1) {
		return false
	}
	for _, route := range evidence.Routes {
		if !validComputeIncarnation(route.IncarnationID) || !validComputeName(route.Name) ||
			!strings.HasPrefix(route.Name, "default-route-") || route.ProviderID != prefix+"routes/"+route.Name ||
			!validUTC(route.CreationTime) || route.CreationTime.Before(evidence.InsertTime) || route.CreationTime.After(evidence.EndTime) {
			return false
		}
	}
	return true
}
