// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"google.golang.org/api/option"
	oslogin "google.golang.org/api/oslogin/v1beta"
)

// osloginCertificate requests one OS Login certificate for the reviewed VM
// and service account through the official client, once and without retry.
// As with the legacy program, only the signed key leaves this function and a
// failure carries no provider text: issuance may have occurred.
func (r *googleIdentityReader) osloginCertificate(ctx context.Context, target osloginCertificateTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errOSLoginCertificate
	}
	parent := "projects/" + target.Project + "/locations/" + target.Region
	request := &oslogin.GoogleCloudOsloginControlplaneRegionalV1betaSignSshPublicKeyRequest{
		SshPublicKey:    target.PublicKey,
		ServiceAccount:  target.ServiceAccount,
		ComputeInstance: "projects/" + target.Project + "/zones/" + target.Zone + "/instances/" + target.InstanceID,
	}
	raw, err := r.singleDispatchWrite(ctx, googleIdentityTarget{Account: target.Account, Project: target.Project},
		http.MethodPost, "oslogin.googleapis.com", "/v1beta/"+parent+":signSshPublicKey", "OSLoginCertificateFailureV1", "",
		func(hc *http.Client, logger *slog.Logger) error {
			api, err := oslogin.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://oslogin.googleapis.com/"), option.WithLogger(logger))
			if err != nil {
				return err
			}
			_, err = api.Projects.Locations.SignSshPublicKey(parent, request).Context(ctx).Do()
			return err
		})
	var reply struct {
		SignedSSHPublicKey string `json:"signedSshPublicKey"`
	}
	if err != nil || json.Unmarshal(raw, &reply) != nil {
		return nil, errOSLoginCertificate
	}
	encoded, _ := json.Marshal(map[string]string{"signedSshPublicKey": reply.SignedSSHPublicKey})
	return parseOSLoginCertificate(encoded)
}

// signOSLoginCertificate chooses the official client under explicit ADC and
// the legacy program otherwise. Callers keep their admission and records.
func (c *ReadClient) signOSLoginCertificate(ctx context.Context, runtime sdkRuntime, target osloginCertificateTarget) ([]byte, error) {
	if c.googleIdentity != nil {
		return c.googleIdentity.osloginCertificate(ctx, target)
	}
	return c.boundary.signOSLoginCertificate(ctx, runtime, target)
}
