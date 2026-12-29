// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/compute/metadata"
)

const googleMetadataURL = "http://169.254.169.254/computeMetadata/v1/"

// googleMetadataIdentity is the credential source of a workload that acts as
// its own attached service account (the Cloud Run wipe job). Project and
// account come from the metadata server and must equal the explicit target;
// no ADC file, environment override or other account is consulted.
type googleMetadataIdentity struct {
	base  http.RoundTripper
	mu    sync.Mutex
	creds *auth.Credentials
}

// newGoogleMetadataIdentityReader selects metadata credentials for every
// official client the reader builds. Cloud API requests still pass through
// the reader's own restricted transports.
func newGoogleMetadataIdentityReader() *googleIdentityReader {
	r := newGoogleIdentityReader("")
	r.base = googleMetadataQuotaHTTP{base: r.base}
	r.metadata = &googleMetadataIdentity{base: &http.Transport{
		Proxy:             nil,
		DialContext:       (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableKeepAlives: true, DisableCompression: true,
		ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 8192,
	}}
	return r
}

func (m *googleMetadataIdentity) credentials() (*auth.Credentials, error) {
	if m == nil || m.base == nil {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.creds == nil {
		provider := auth.NewCachedTokenProvider(googleMetadataToken{m}, &auth.CachedTokenProviderOptions{DisableAsyncRefresh: true})
		m.creds = auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: provider})
	}
	return m.creds, nil
}

// identity proves the workload's project, project number and attached
// account before any Cloud API request; it replaces the userinfo and project
// reads, which a service-account token without the email scope cannot make.
func (m *googleMetadataIdentity) identity(ctx context.Context, target googleIdentityTarget) (googleProjectIdentity, error) {
	fail := func() (googleProjectIdentity, error) {
		return googleProjectIdentity{}, googleIdentityFailure(ReadFailureIdentity)
	}
	project, err := m.value(ctx, "project/project-id", 64)
	if err != nil || project != target.Project {
		return fail()
	}
	number, err := m.value(ctx, "project/numeric-project-id", 32)
	if err != nil {
		return fail()
	}
	n, err := strconv.ParseUint(number, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != number || (target.ProjectNumber != "" && target.ProjectNumber != number) {
		return fail()
	}
	email, err := m.value(ctx, "instance/service-accounts/default/email", 256)
	if err != nil || email != target.Account || ctx.Err() != nil {
		return fail()
	}
	return googleProjectIdentity{Account: email, Project: project, ProjectNumber: number}, nil
}

// value reads one metadata key through the official metadata client. The
// transport admits only the fixed link-local URL (a GCE_METADATA_HOST
// override fails closed), sends only the flavor header and admits one
// request, so the client's retry loop can never repeat it.
func (m *googleMetadataIdentity) value(ctx context.Context, key string, limit int64) (string, error) {
	if m == nil || m.base == nil || ctx == nil || ctx.Err() != nil {
		return "", googleIdentityFailure(ReadFailureIdentity)
	}
	transport := &googleMetadataHTTP{base: m.base, url: googleMetadataURL + key, limit: limit}
	hc := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: noGoogleIdentityRedirect}
	reader := metadata.NewWithOptions(&metadata.Options{Client: hc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	value, err := reader.GetWithContext(ctx, key)
	if err != nil || !transport.observed || ctx.Err() != nil || value != string(transport.raw) {
		return "", googleIdentityFailure(ReadFailureIdentity)
	}
	return value, nil
}

// googleMetadataToken mints the attached account's access token. Only a
// bounded Bearer token with a bounded lifetime is accepted.
type googleMetadataToken struct{ m *googleMetadataIdentity }

func (t googleMetadataToken) Token(ctx context.Context) (*auth.Token, error) {
	acquired := time.Now().UTC()
	raw, err := t.m.value(ctx, "instance/service-accounts/default/token", 32<<10)
	if err != nil {
		return nil, err
	}
	var wire struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if !backupAuditExactJSON([]byte(raw), "access_token expires_in token_type") || decodeVersionJSON([]byte(raw), &wire) != nil ||
		wire.TokenType != "Bearer" || wire.ExpiresIn < 60 || wire.ExpiresIn > 3600 || len(wire.AccessToken) < 20 || len(wire.AccessToken) > 16<<10 {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	for _, b := range []byte(wire.AccessToken) {
		if b < 33 || b > 126 {
			return nil, googleIdentityFailure(ReadFailureIdentity)
		}
	}
	return &auth.Token{Value: wire.AccessToken, Type: "Bearer", Expiry: acquired.Add(time.Duration(wire.ExpiresIn) * time.Second)}, nil
}

type googleMetadataHTTP struct {
	base           http.RoundTripper
	url            string
	limit          int64
	sent, observed bool
	raw            []byte
}

func (t *googleMetadataHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	invalid := googleIdentityFailure(ReadFailureIdentity)
	if request == nil || request.URL == nil || t.sent || request.Context().Err() != nil || request.Method != http.MethodGet || (request.Body != nil && request.Body != http.NoBody) ||
		request.URL.String() != t.url || (request.Host != "" && request.Host != request.URL.Host) || request.Header.Get("Metadata-Flavor") != "Google" || request.Header.Get("Authorization") != "" {
		return nil, invalid
	}
	t.sent = true
	projected, err := http.NewRequestWithContext(request.Context(), http.MethodGet, t.url, nil)
	if err != nil {
		return nil, invalid
	}
	projected.Header.Set("Metadata-Flavor", "Google")
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	defer func() { _ = response.Body.Close() }()
	flavors := response.Header.Values("Metadata-Flavor")
	if response.StatusCode != http.StatusOK || len(flavors) != 1 || flavors[0] != "Google" || response.Header.Get("Content-Encoding") != "" {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, t.limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > t.limit || request.Context().Err() != nil {
		return nil, invalid
	}
	t.raw, t.observed = data, true
	return &http.Response{StatusCode: http.StatusOK, Status: response.Status, Proto: response.Proto, ProtoMajor: response.ProtoMajor, ProtoMinor: response.ProtoMinor,
		Header: response.Header.Clone(), Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Request: request}, nil
}

// googleMetadataQuotaHTTP removes the quota-project header the shared Cloud
// API transports add. The attached service account calls only its own
// project, whose quota applies by default, as the SDK's requests from the
// job did; naming a quota project would require serviceusage.services.use,
// which the wipe role does not grant.
type googleMetadataQuotaHTTP struct{ base http.RoundTripper }

func (t googleMetadataQuotaHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || t.base == nil {
		return nil, googleIdentityFailure(ReadFailureIdentity)
	}
	if request.Header.Get("X-Goog-User-Project") == "" {
		return t.base.RoundTrip(request)
	}
	projected := request.Clone(request.Context())
	projected.Header.Del("X-Goog-User-Project")
	return t.base.RoundTrip(projected)
}
