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
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"google.golang.org/api/option"
	storage "google.golang.org/api/storage/v1"
)

var errGoogleObjectMedia = errors.New("google storage object read refused or incomplete")

// googleObjectMediaTarget is one exact object generation; content is never
// selected by name alone.
type googleObjectMediaTarget struct {
	Identity       googleIdentityTarget
	Bucket, Object string
	Generation     int64
}

func (t googleObjectMediaTarget) valid() bool {
	return accountPattern.MatchString(t.Identity.Account) && runProjectPattern.MatchString(t.Identity.Project) && storageBucketNamePattern.MatchString(t.Bucket) && t.Object != "" && len(t.Object) <= 1024 && validTeardownObjectName(t.Object) && !strings.ContainsAny(t.Object, " \t\r\n") && t.Generation > 0
}

// readObjectGeneration returns at most limit bytes of one exact generation.
// It uses the official client only and never falls back.
func (c *ReadClient) readObjectGeneration(ctx context.Context, source string, common commandContext, bucket, object string, generation int64, limit int64) ([]byte, error) {
	target := googleObjectMediaTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, bucket, object, generation}
	if ctx == nil || ctx.Err() != nil || !target.valid() || limit <= 0 || limit > readStdoutLimit || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, errGoogleObjectMedia
	}
	bounded, cancel := context.WithTimeout(withFreshReads(ctx), c.commandTimeout)
	defer cancel()
	var out bytes.Buffer
	if err := c.googleIdentity.objectMedia(bounded, target, &boundedWriter{w: &out, remaining: limit}, c.commandTimeout); err != nil || bounded.Err() != nil {
		return nil, errGoogleObjectMedia
	}
	return out.Bytes(), nil
}

// hashBackupObject streams one exact generation into the size- and
// CRC32C-checked hasher without retaining the content. For a PBM chunk
// (target.decoded > 0) it also s2-decodes the stream and requires exactly
// target.decoded bytes.
func (c *ReadClient) hashBackupObject(ctx context.Context, target backupObjectReadTarget, timeout time.Duration) (backupObjectDigest, error) {
	generation, err := strconv.ParseInt(target.generation, 10, 64)
	media := googleObjectMediaTarget{googleIdentityTarget{Account: target.account, Project: target.project}, target.bucket, target.object, generation}
	if ctx == nil || ctx.Err() != nil || err != nil || !target.valid() || !media.valid() || timeout <= 0 || timeout > storageStepTimeout {
		return backupObjectDigest{}, errBackupDeny
	}
	runContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hasher := newBackupObjectHasher(target.size, cancel)
	var sink io.Writer = hasher
	var decoder *pbmChunkDecoder
	if target.decoded > 0 {
		decoder = newPBMChunkDecoder(target.decoded)
		sink = io.MultiWriter(hasher, decoder)
	}
	err = c.googleIdentity.objectMedia(runContext, media, sink, timeout)
	var decoded int64
	var decodeErr error
	if decoder != nil {
		decoded, decodeErr = decoder.finish()
	}
	if err != nil || ctx.Err() != nil || runContext.Err() != nil || decodeErr != nil || decoded != target.decoded {
		return backupObjectDigest{}, errBackupDeny
	}
	digest, err := hasher.result(target.crc32c)
	if err != nil {
		return backupObjectDigest{}, errBackupDeny
	}
	digest.Decoded = decoded
	return digest, nil
}

type boundedWriter struct {
	w         io.Writer
	remaining int64
}

func (b *boundedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > b.remaining {
		b.remaining = -1
		return 0, errGoogleObjectMedia
	}
	b.remaining -= int64(len(p))
	return b.w.Write(p)
}

// objectMedia downloads one exact object generation through the official
// storage client and copies it to w. The transport admits a single request,
// refuses transcoded or encoded content, and the copy fails if w refuses.
func (r *googleIdentityReader) objectMedia(ctx context.Context, target googleObjectMediaTarget, w io.Writer, timeout time.Duration) error {
	if ctx == nil || ctx.Err() != nil || !target.valid() || w == nil || timeout <= 0 {
		return errGoogleObjectMedia
	}
	creds, err := r.identityCredentials(ctx, target.Identity)
	if err != nil {
		return errGoogleObjectMedia
	}
	defer r.closeIdle()
	if _, err := r.readWithCredentials(ctx, target.Identity, creds); err != nil {
		return errGoogleObjectMedia
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleObjectMediaHTTP{base: r.base, target: target}
	hc, err := httptransport.NewClient(&httptransport.Options{Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Identity.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport})
	if err != nil {
		return errGoogleObjectMedia
	}
	hc.Timeout = timeout
	hc.CheckRedirect = noGoogleIdentityRedirect
	hc.Transport = googleReadContextHTTP{ctx: ctx, base: hc.Transport}
	api, err := storage.NewService(ctx, option.WithHTTPClient(hc), option.WithEndpoint("https://storage.googleapis.com/storage/v1/"), option.WithLogger(logger))
	if err != nil {
		return errGoogleObjectMedia
	}
	response, err := api.Objects.Get(target.Bucket, target.Object).Generation(target.Generation).Context(ctx).Download()
	if err != nil || response == nil || response.Body == nil || !transport.admitted.Load() {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return errGoogleObjectMedia
	}
	_, copyErr := io.Copy(w, response.Body)
	closeErr := response.Body.Close()
	if copyErr != nil || closeErr != nil || ctx.Err() != nil {
		return errGoogleObjectMedia
	}
	return nil
}

type googleObjectMediaHTTP struct {
	base     http.RoundTripper
	target   googleObjectMediaTarget
	used     atomic.Bool
	admitted atomic.Bool
}

func (t *googleObjectMediaHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !t.target.valid() {
		return nil, errGoogleObjectMedia
	}
	prefix := "/storage/v1/b/" + t.target.Bucket + "/o/"
	escapedObject, inBucket := strings.CutPrefix(req.URL.EscapedPath(), prefix)
	query := url.Values{"alt": {"media"}, "generation": {strconv.FormatInt(t.target.Generation, 10)}, "prettyPrint": {"false"}}
	sent, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "storage.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || !inBucket || escapedObject == "" || strings.Contains(escapedObject, "/") || req.URL.Path != prefix+t.target.Object || sent.Encode() != query.Encode() || (req.Host != "" && req.Host != req.URL.Host) || (req.Body != nil && req.Body != http.NoBody) || req.Header.Get("Range") != "" || req.Header.Get("If-None-Match") != "" || req.Header.Get("X-HTTP-Method-Override") != "" || req.Context().Err() != nil || t.used.Swap(true) {
		return nil, errGoogleObjectMedia
	}
	// Ask for the stored bytes; transparent decompression would change them.
	projected := req.Clone(req.Context())
	projected.Header.Set("Accept-Encoding", "identity")
	res, err := t.base.RoundTrip(projected)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		return nil, errGoogleObjectMedia
	}
	if res.StatusCode != http.StatusOK || res.Uncompressed || res.Header.Get("Content-Encoding") != "" || req.Context().Err() != nil {
		_ = res.Body.Close()
		return nil, errGoogleObjectMedia
	}
	t.admitted.Store(true)
	return res, nil
}
