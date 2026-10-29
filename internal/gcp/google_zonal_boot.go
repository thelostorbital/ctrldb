// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
)

const googleZonalBootFields = "fingerprint,zone,metadata(items)"

var errGoogleZonalBoot = errors.New("google zonal boot metadata read rejected")

type googleZonalBootKind uint8

const (
	googleZonalBootKeys googleZonalBootKind = iota
	googleZonalBootCount
)

func (k googleZonalBootKind) valid() bool {
	return k == googleZonalBootKeys || k == googleZonalBootCount
}
func (k googleZonalBootKind) source() string {
	if k == googleZonalBootCount {
		return "zonal boot metadata key count"
	}
	return "zonal boot metadata keys"
}

type googleZonalBootTarget struct {
	Identity googleIdentityTarget
	Zone     string
}

func (t googleZonalBootTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && iamProjectIDPattern.MatchString(t.Identity.Project) && iamUniqueIDPattern.MatchString(t.Identity.ProjectNumber) && bootMetadataZonePattern.MatchString(t.Zone)
}
func (t googleZonalBootTarget) path() string {
	return "/compute/v1/projects/" + t.Identity.Project + "/zones/" + t.Zone + "/instanceSettings"
}

func (c *ReadClient) readZonalBootMetadata(ctx context.Context, common commandContext, kind googleZonalBootKind) ([]byte, error) {
	failure := &ReadError{kind: ReadFailureProcess, source: kind.source()}
	target := googleZonalBootTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, common.zone}
	if c == nil || ctx == nil || ctx.Err() != nil || !target.valid() || !kind.valid() || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, failure
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	if c.googleIdentity == nil {
		projection := zonalBootKeysProjection
		if kind == googleZonalBootCount {
			projection = zonalBootCountProjection
		}
		return c.run(bounded, kind.source(), append(globalArguments(common, "compute", "project-zonal-metadata", "describe", "--zone="+common.zone), projection))
	}
	raw, err := c.googleIdentity.zonalBootMetadata(bounded, target, kind)
	if err != nil {
		return nil, failure
	}
	return raw, nil
}

func (r *googleIdentityReader) zonalBootMetadata(ctx context.Context, target googleZonalBootTarget, kind googleZonalBootKind) ([]byte, error) {
	if !target.valid() || !kind.valid() {
		return nil, errGoogleZonalBoot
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
	transport := &googleZonalBootHTTP{base: r.base, target: target, kind: kind}
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}),
		Headers:          http.Header{"X-Goog-User-Project": []string{target.Identity.Project}},
		DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errGoogleZonalBoot
	}
	httpClient.Timeout = 30 * time.Second
	httpClient.CheckRedirect = noGoogleIdentityRedirect
	client, err := compute.NewInstanceSettingsRESTClient(ctx, option.WithHTTPClient(httpClient), option.WithEndpoint("https://compute.googleapis.com"), option.WithLogger(logger))
	if err != nil {
		return nil, errGoogleZonalBoot
	}
	defer func() { _ = client.Close() }()
	// The API represents metadata as a string map. The transport projects its
	// keys/count before the SDK or caller can retain values. Each projection
	// remains a separate fresh observation, matching the existing protocol.
	_, _ = client.Get(ctx, &computepb.GetInstanceSettingRequest{Project: target.Identity.Project, Zone: target.Zone}, gax.WithRetry(func() gax.Retryer { return nil }))
	if ctx.Err() != nil || !transport.success {
		return nil, errGoogleZonalBoot
	}
	return transport.raw, nil
}

type googleZonalBootHTTP struct {
	base    http.RoundTripper
	target  googleZonalBootTarget
	kind    googleZonalBootKind
	raw     []byte
	success bool
}

func (t *googleZonalBootHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google zonal boot metadata transport rejected")
	if req == nil || req.URL == nil || !t.target.valid() || !t.kind.valid() || req.URL.Scheme != "https" || req.URL.Host != "compute.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != t.target.path() || req.Method != http.MethodGet || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("If-None-Match") != "" || req.URL.RawQuery != "" {
		return nil, invalid
	}
	projected := req.Clone(req.Context())
	projected.URL.RawQuery = url.Values{"fields": []string{googleZonalBootFields}}.Encode()
	response, err := t.base.RoundTrip(projected)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit+1))
	defer clear(raw)
	_ = response.Body.Close()
	if err != nil || int64(len(raw)) > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		projected, err := projectGoogleZonalBoot(raw, t.kind)
		if err != nil {
			return nil, invalid
		}
		t.raw, t.success = projected, true
	}
	// Do not pass value-bearing provider bytes into the SDK response or errors.
	response.Body = io.NopCloser(strings.NewReader("{}"))
	response.ContentLength = 2
	if response.Header == nil {
		response.Header = make(http.Header)
	}
	response.Header.Set("Content-Length", "2")
	return response, nil
}

// projectGoogleZonalBoot preserves the SDK's two public projections. Values
// remain confined to temporary adapter processing; they are never returned,
// cached or logged.
func projectGoogleZonalBoot(raw []byte, kind googleZonalBootKind) ([]byte, error) {
	if !kind.valid() {
		return nil, errGoogleZonalBoot
	}
	var wire struct {
		Fingerprint *string `json:"fingerprint"`
		Zone        *string `json:"zone"`
		Metadata    *struct {
			Items json.RawMessage `json:"items,omitempty"`
		} `json:"metadata,omitempty"`
	}
	if decodeNetworkProviderJSON(raw, &wire) != nil {
		return nil, errGoogleZonalBoot
	}
	if wire.Fingerprint == nil || wire.Zone == nil {
		return nil, errGoogleZonalBoot
	}
	fingerprint, err := base64.StdEncoding.DecodeString(*wire.Fingerprint)
	if err != nil {
		return nil, errGoogleZonalBoot
	}
	encoded := base64.StdEncoding.EncodeToString(fingerprint)
	// The SDK uses Python encodebytes (76-column wrapping, final newline removed).
	lines := []string{}
	for len(encoded) > 76 {
		lines = append(lines, encoded[:76])
		encoded = encoded[76:]
	}
	lines = append(lines, encoded)
	result := map[string]any{"fingerprint": strings.Join(lines, "\n"), "zone": *wire.Zone}
	if wire.Metadata != nil {
		metadata := map[string]any{}
		result["metadata"] = metadata
		items := wire.Metadata.Items
		defer clear(items)
		if len(items) > 0 && !bytes.Equal(bytes.TrimSpace(items), []byte("null")) {
			var values map[string]json.RawMessage
			if json.Unmarshal(items, &values) != nil || values == nil {
				return nil, errGoogleZonalBoot
			}
			keys := make([]string, 0, len(values))
			for key, value := range values {
				defer clear(value)
				if len(value) == 0 || value[0] != '"' {
					return nil, errGoogleZonalBoot
				}
				keys = append(keys, key)
			}
			sort.Strings(keys)
			if kind == googleZonalBootCount {
				metadata["items"] = len(keys)
			} else {
				metadata["items"] = strings.Join(keys, ",")
			}
		}
	}
	return json.Marshal(result)
}
