// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ImageAuthority must revalidate host ownership and persist single-use intent
// before dispatch, and durably retain the verified result. Callbacks must not
// call this Client: its request gate is held. Pulls do not grant cleanup custody.
type ImageAuthority interface {
	BeforePull(context.Context, string, string) error
	RecordImage(context.Context, ImageReceipt) error
}

type ImageReceipt struct {
	Schema       string    `json:"schema"`
	DaemonID     string    `json:"daemonId"`
	Reference    string    `json:"reference"`
	ConfigDigest string    `json:"configDigest"`
	ObservedAt   time.Time `json:"observedAt"`
}

// PullImage permits only compiled release images, once each per connection.
// It never imports, tags, deletes, supplies registry credentials, or retries.
// A failed or interrupted pull can leave layers: preserve the host claim and
// investigate. Success proves availability, not creation ownership of layers.
func (c *Client) PullImage(ctx context.Context, reference string, authority ImageAuthority) (ImageReceipt, error) {
	var bit uint32
	switch reference {
	case host.MongoImage:
		bit = 1
	case host.PBMImage:
		bit = 2
	default:
		return ImageReceipt{}, errEngine
	}
	if ctx == nil || c == nil || c.done == nil || c.pullAttempted == nil || authority == nil || ctx.Err() != nil {
		return ImageReceipt{}, errEngine
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return ImageReceipt{}, errEngine
	case <-c.done:
		return ImageReceipt{}, errEngine
	}
	select {
	case <-c.done:
		return ImageReceipt{}, errEngine
	default:
	}
	if c.gatewayBound.Load() || c.pullAttempted.Load()&bit != 0 {
		return ImageReceipt{}, errEngine
	}
	// The shared gate and shared bitset also serialize copied Client handles.
	c.pullAttempted.Or(bit)
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	if authority.BeforePull(ctx, reference, c.daemonID) != nil || ctx.Err() != nil {
		return ImageReceipt{}, errEngine
	}
	query := url.Values{"fromImage": {reference}, "platform": {"linux/amd64"}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+api+"/images/create?"+query.Encode(), nil)
	if err != nil {
		return ImageReceipt{}, errEngine
	}
	request.Header.Set("Accept", "application/json")
	// Use the same transport/socket; ordinary observation timeouts are too short
	// for a registry transfer. The enclosing claim can impose an earlier deadline.
	httpClient := *c.http
	httpClient.Timeout = 15 * time.Minute
	response, err := httpClient.Do(request)
	if err != nil {
		return ImageReceipt{}, errEngine
	}
	streamErr := readPullResponse(response)
	closeErr := response.Body.Close()
	if streamErr != nil || closeErr != nil || ctx.Err() != nil {
		return ImageReceipt{}, errEngine
	}
	// A status string is not proof. Independently inspect the digest reference on
	// this same authenticated connection after the complete response stream.
	request, err = http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+api+"/images/"+url.PathEscape(reference)+"/json", nil)
	if err != nil {
		return ImageReceipt{}, errEngine
	}
	request.Header.Set("Accept", "application/json")
	response, err = c.http.Do(request)
	if err != nil {
		return ImageReceipt{}, errEngine
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
	closeErr = response.Body.Close()
	if readErr != nil || closeErr != nil || response.Close || response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" || ctx.Err() != nil {
		return ImageReceipt{}, errEngine
	}
	digest, err := verifyPulledImage(data, reference)
	if err != nil {
		return ImageReceipt{}, errEngine
	}
	receipt := ImageReceipt{"HostImageAvailabilityV1", c.daemonID, reference, digest, walltime.Now()}
	recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer recordCancel()
	if authority.RecordImage(recordCtx, receipt) != nil {
		return ImageReceipt{}, errEngine
	}
	good = true
	return receipt, nil
}

func readPullResponse(response *http.Response) error {
	if response.StatusCode != http.StatusOK || response.Close || response.Header.Get("Content-Type") != "application/json" {
		return errEngine
	}
	// Bound the complete stream and each object. Unknown/error frames, duplicate
	// fields, truncated streams and trailing junk all invalidate the outcome.
	limited := &io.LimitedReader{R: response.Body, N: 16 << 20}
	decoder := json.NewDecoder(limited)
	messages := 0
	for {
		var raw json.RawMessage
		err := decoder.Decode(&raw)
		if err == io.EOF && limited.N > 0 && messages > 0 {
			return nil
		}
		if err != nil || limited.N == 0 || messages >= 65536 {
			return errEngine
		}
		obj, err := object(raw, "status id progressDetail")
		if err != nil {
			return errEngine
		}
		for _, name := range []string{"status", "id"} {
			if _, ok := obj[name]; ok {
				var text string
				if field(obj, name, &text) != nil {
					return errEngine
				}
			}
		}
		if value, ok := obj["progressDetail"]; ok {
			progress, err := object(value, "current total start hidecounts units")
			if err != nil {
				return errEngine
			}
			for _, name := range []string{"current", "total", "start"} {
				if _, ok := progress[name]; ok {
					var n int64
					if field(progress, name, &n) != nil || n < 0 {
						return errEngine
					}
				}
			}
			if _, ok := progress["hidecounts"]; ok {
				var flag bool
				if field(progress, "hidecounts", &flag) != nil {
					return errEngine
				}
			}
			if _, ok := progress["units"]; ok {
				var units string
				if field(progress, "units", &units) != nil {
					return errEngine
				}
			}
		}
		messages++
	}
}

const imageInspectKeys = "Id RepoTags RepoDigests Parent Comment Created DockerVersion Author Config Architecture Variant Os OsVersion Size GraphDriver RootFS Metadata Descriptor Manifests"

func verifyPulledImage(data []byte, reference string) (string, error) {
	obj, err := object(data, imageInspectKeys)
	var id, arch, system string
	var digests []string
	if err != nil || field(obj, "Id", &id) != nil || !strings.HasPrefix(id, "sha256:") || !fullID.MatchString(strings.TrimPrefix(id, "sha256:")) || field(obj, "Architecture", &arch) != nil || arch != "amd64" || field(obj, "Os", &system) != nil || system != "linux" || field(obj, "RepoDigests", &digests) != nil {
		return "", errEngine
	}
	if (reference == host.MongoImage && id != host.MongoImageConfigDigest) ||
		(reference == host.PBMImage && id != host.PBMImageConfigDigest) {
		return "", errEngine
	}
	// Docker's familiar rendering drops docker.io and the official library path.
	expected := strings.TrimPrefix(strings.TrimPrefix(reference, "docker.io/"), "library/")
	found := false
	seen := map[string]bool{}
	for _, digest := range digests {
		if seen[digest] {
			return "", errEngine
		}
		seen[digest] = true
		if digest == reference || digest == expected {
			found = true
		}
	}
	if !found {
		return "", errEngine
	}
	return id, nil
}
