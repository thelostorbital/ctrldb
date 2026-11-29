// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestGoogleOSLoginCertificateSignsOnceWithTheReviewedRequest(t *testing.T) {
	target, _, certificate := certificateTarget(t)
	target.Account = "operator@example.com"
	reply, _ := json.Marshal(map[string]string{"signedSshPublicKey": certificate})
	reader, requests, bodies := drTransferReaderFixture(t, []drReply{{200, string(reply)}})
	got, err := reader.osloginCertificate(context.Background(), target)
	if err != nil || string(got) != certificate || len(*requests) != 1 {
		t.Fatal("certificate", err)
	}
	r := (*requests)[0]
	if r.Method != "POST" || r.URL.EscapedPath() != "/v1beta/projects/example-project/locations/us-central1:signSshPublicKey" {
		t.Fatal("request changed", r.Method, r.URL)
	}
	var sent map[string]string
	if json.Unmarshal([]byte((*bodies)[0]), &sent) != nil || len(sent) != 3 || sent["sshPublicKey"] != target.PublicKey || sent["serviceAccount"] != target.ServiceAccount || sent["computeInstance"] != "projects/example-project/zones/us-central1-a/instances/1234567890123456789" {
		t.Fatalf("body %s", (*bodies)[0])
	}
	for name, replies := range map[string][]drReply{
		"provider failure":  {{503, `{"error":{"code":503,"message":"secret detail"}}`}},
		"not a certificate": {{200, `{"signedSshPublicKey":"ssh-ed25519 AAAA"}`}},
		"empty":             {{200, `{}`}},
	} {
		t.Run(name, func(t *testing.T) {
			reader, requests, _ := drTransferReaderFixture(t, replies)
			got, err := reader.osloginCertificate(context.Background(), target)
			if err == nil || got != nil || len(*requests) != 1 || strings.Contains(err.Error(), "secret") {
				t.Fatal("accepted or retried", err, len(*requests))
			}
		})
	}
	invalid := target
	invalid.ServiceAccount = "other@foreign-project.iam.gserviceaccount.com"
	reader, requests, _ = drTransferReaderFixture(t, nil)
	if _, err := reader.osloginCertificate(context.Background(), invalid); err == nil || len(*requests) != 0 {
		t.Fatal("unreviewed service account signed")
	}
}
