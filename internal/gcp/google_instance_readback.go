// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

// The SDK projection silently omits the nonexistent NIC-level externalIpv6
// property. The v1 API exposes IPv6 access through ipv6AccessConfigs, retained
// in full here. Keep the legacy projection and strict domain rejection intact.
const googleInstanceReadbackFields = "id,name,selfLink,zone,creationTimestamp,status,machineType,canIpForward,deletionProtection,labels,tags(items),disks(source,deviceName,index,boot,autoDelete,interface,mode,type),networkInterfaces(network,subnetwork,networkIP,stackType,accessConfigs,ipv6AccessConfigs),metadata(items(key,value)),serviceAccounts(email,scopes),scheduling(automaticRestart,onHostMaintenance,preemptible,provisioningModel,maxRunDuration,terminationTime,instanceTerminationAction),resourceStatus(scheduling(terminationTimestamp)),shieldedInstanceConfig(enableSecureBoot,enableVtpm,enableIntegrityMonitoring),reservationAffinity(consumeReservationType)"

type googleInstanceReadKind uint8

const (
	googleInstanceProvisioned googleInstanceReadKind = iota
	googleInstanceHostAttachment
	googleInstanceHostBackup
	googleInstancePower
	googleInstanceBootstrap
	googleInstanceBootstrapSerial
)

func (k googleInstanceReadKind) fields() string {
	switch k {
	case googleInstanceProvisioned:
		return googleInstanceReadbackFields
	case googleInstanceHostAttachment:
		return "id,name,selfLink,zone,creationTimestamp,status,disks(source,deviceName,index,boot,autoDelete,interface,mode,type)"
	case googleInstanceHostBackup:
		return googleInstanceHostAttachment.fields() + ",serviceAccounts(email,scopes)"
	case googleInstancePower:
		return googleInstanceHostAttachment.fields() + ",deletionProtection,machineType"
	case googleInstanceBootstrap:
		return bootstrapInstanceProjection
	case googleInstanceBootstrapSerial:
		return "contents,start,next"
	default:
		return ""
	}
}

var errInstanceReadback = errors.New("original instance read failed")

type googleOriginalInstanceTarget struct {
	Identity googleIdentityTarget
	Zone     string
	ID       string
}

func (t googleOriginalInstanceTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && hostDiskZonePattern.MatchString(t.Zone) && validNetworkID(t.ID)
}

func (t googleOriginalInstanceTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/zones/" + t.Zone + "/instances/" + t.ID
}

func (c *ReadClient) readOriginalInstance(ctx context.Context, common commandContext, zone, id string) ([]byte, error) {
	target := googleOriginalInstanceTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, zone, id}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errInstanceReadback
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "original provisioned instance", globalArguments(common, "compute", "instances", "describe", id, "--zone="+zone, "--format=json("+instanceReadbackProjection+")"))
	}
	return c.googleIdentity.originalInstance(bounded, target)
}

func (c *ReadClient) readHostInstanceAttachment(ctx context.Context, common commandContext, id string) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: "host instance attachment"}
	target := googleOriginalInstanceTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, common.zone, id}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "host instance attachment", hostDiskArguments(common, "instances", id, hostInstanceProjection))
	}
	raw, err := c.googleIdentity.instanceReadback(bounded, target, googleInstanceHostAttachment)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

// readBootstrapSerial observes only port 4 from offset zero on the original
// numeric VM. Every call is fresh, including when other reads may be reused.
func (c *ReadClient) readBootstrapSerial(ctx context.Context, common commandContext, id string) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: "bootstrap serial port"}
	target := googleOriginalInstanceTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, common.zone, id}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "bootstrap serial port", globalArguments(common, "compute", "instances", "get-serial-port-output", id, "--zone="+common.zone, "--port=4", "--start=0", "--format=json(contents,start,next)"))
	}
	raw, err := c.googleIdentity.instanceReadback(bounded, target, googleInstanceBootstrapSerial)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (c *ReadClient) readBootstrapInstance(ctx context.Context, common commandContext, id string, afterSerial bool) ([]byte, error) {
	source := "bootstrap original instance"
	if afterSerial {
		source = "bootstrap original instance after serial read"
	}
	failure := &ReadError{kind: ReadFailureProcess, source: source}
	target := googleOriginalInstanceTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, common.zone, id}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, source, globalArguments(common, "compute", "instances", "describe", id, "--zone="+common.zone, "--format=json("+bootstrapInstanceProjection+")"))
	}
	raw, err := c.googleIdentity.instanceReadback(bounded, target, googleInstanceBootstrap)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (c *ReadClient) readInstancePowerVM(ctx context.Context, common commandContext, id string) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: "original numeric VM power state"}
	target := googleOriginalInstanceTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, common.zone, id}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "original numeric VM power state", hostDiskArguments(common, "instances", id, instancePowerProjection))
	}
	raw, err := c.googleIdentity.instanceReadback(bounded, target, googleInstancePower)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (c *ReadClient) readHostBackupInstance(ctx context.Context, common commandContext, id string) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: "host PBM service account attachment"}
	target := googleOriginalInstanceTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, common.zone, id}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		return c.run(bounded, "host PBM service account attachment", hostDiskArguments(common, "instances", id, hostBackupIdentityProjection))
	}
	raw, err := c.googleIdentity.instanceReadback(bounded, target, googleInstanceHostBackup)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (r *googleIdentityReader) originalInstance(ctx context.Context, target googleOriginalInstanceTarget) ([]byte, error) {
	return r.instanceReadback(ctx, target, googleInstanceProvisioned)
}

func (r *googleIdentityReader) instanceReadback(ctx context.Context, target googleOriginalInstanceTarget, kind googleInstanceReadKind) ([]byte, error) {
	if !target.valid() || kind.fields() == "" {
		return nil, errInstanceReadback
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return nil, err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleOriginalInstanceHTTP{base: r.base, target: target, kind: kind}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errInstanceReadback
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewInstancesRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errInstanceReadback
	}
	defer func() { _ = client.Close() }()
	// Match the SDK's numeric Get selector. Keep the raw projection so protobuf
	// decoding cannot discard unknown fields or normalize ambiguous evidence.
	// The unchanged domain parser validates it before any proof can be returned.
	if kind == googleInstanceBootstrapSerial {
		port, start := int32(4), int64(0)
		_, _ = client.GetSerialPortOutput(ctx, &computepb.GetSerialPortOutputInstanceRequest{Project: target.Identity.Project, Zone: target.Zone, Instance: target.ID, Port: &port, Start: &start}, gax.WithRetry(func() gax.Retryer { return nil }))
	} else {
		_, _ = client.Get(ctx, &computepb.GetInstanceRequest{Project: target.Identity.Project, Zone: target.Zone, Instance: target.ID}, gax.WithRetry(func() gax.Retryer { return nil }))
	}
	if ctx.Err() != nil || !transport.success {
		return nil, errInstanceReadback
	}
	return transport.raw, nil
}

type googleOriginalInstanceHTTP struct {
	base    http.RoundTripper
	target  googleOriginalInstanceTarget
	kind    googleInstanceReadKind
	raw     []byte
	success bool
}

func (t *googleOriginalInstanceHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google original instance transport rejected")
	path, query := t.target.path(), ""
	if t.kind == googleInstanceBootstrapSerial {
		path += "/serialPort"
		query = "port=4&start=0"
	}
	if req == nil || req.URL == nil || !t.target.valid() || t.kind.fields() == "" || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != path || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != query {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	params := req.URL.Query()
	params.Set("fields", t.kind.fields())
	projected.URL.RawQuery = params.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		t.raw, t.success = raw, true
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
