// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestMongoNetworkRejectsMismatchAndDrift(t *testing.T) {
	for _, fault := range []string{"none", "multiple NICs", "hostname", "ip", "NIC drift", "hostname drift", "ip drift", "VM drift", "permission", "flavor", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			values := fixtureMetadataValues()
			const base = "/computeMetadata/v1/"
			values[base+"instance/network-interfaces/"] = "0/\n"
			values[base+"instance/network-interfaces/0/ip"] = "10.20.0.2"
			values[base+"instance/hostname"] = "db.example.internal"
			counts := map[string]int{}
			client := &http.Client{Transport: identityTransport(func(r *http.Request) (*http.Response, error) {
				counts[r.URL.Path]++
				value, ok := values[r.URL.Path]
				if !ok {
					t.Error("unexpected metadata path")
				}
				key := strings.TrimPrefix(r.URL.Path, base)
				second := counts[r.URL.Path] > 1
				switch {
				case key == "instance/network-interfaces/" && (fault == "multiple NICs" || fault == "NIC drift" && second):
					value = "0/\n1/\n"
				case key == "instance/hostname" && (fault == "hostname" || fault == "hostname drift" && second):
					value = "other.example.internal"
				case key == "instance/network-interfaces/0/ip" && (fault == "ip" || fault == "ip drift" && second):
					value = "10.20.0.3"
				case key == "instance/id" && fault == "VM drift" && second:
					value = "1234567890123456790"
				}
				status := 200
				header := http.Header{"Metadata-Flavor": {"Google"}}
				if fault == "permission" {
					status = 403
				}
				if fault == "flavor" {
					header = http.Header{}
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(value))}, nil
			})}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancelled" {
				cancel()
			}
			request := Request{Project: "example-project", Zone: "us-central1-a", InstanceID: "1234567890123456789", BootDevice: "example-boot", DataDevice: "example-data", MemberDNS: "db.example.internal"}
			err := verifyMongoNetwork(ctx, client, request, netip.MustParseAddr("10.20.0.2"))
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("changed or unavailable network admitted")
			}
			if fault == "cancelled" && len(counts) != 0 {
				t.Fatal("cancelled request made provider calls")
			}
		})
	}
}
