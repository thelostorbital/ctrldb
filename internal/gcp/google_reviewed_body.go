// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// A reviewed request body is decoded strictly into the generated client type
// (unknown fields refused), but the generated encoder omits zero values: a
// reviewed false, zero or empty list (for example autoCreateSubnetworks=false,
// a disk's autoDelete=false or a NIC's accessConfigs=[]) would not reach the
// API. The single-dispatch transport therefore overlays the reviewed body on
// the client's encoding: every value the client sent stands, and every
// reviewed value it omitted is restored. The reviewed document travels with
// the request context, set by the caller right after the strict decode.

type reviewedBodyKey struct{}

type reviewedBody struct {
	// field names the request member that carries the reviewed document
	// ("policy" for setIamPolicy requests); empty for the whole body.
	field string
	raw   json.RawMessage
}

// withReviewedBody binds the reviewed document to the writes made with ctx.
func withReviewedBody(ctx context.Context, field string, raw json.RawMessage) context.Context {
	return context.WithValue(ctx, reviewedBodyKey{}, reviewedBody{field: field, raw: bytes.Clone(raw)})
}

// decodeReviewedBody decodes a closed reviewed body strictly: unknown fields
// are refused and nothing may follow the document.
func decodeReviewedBody(body json.RawMessage, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.More() {
		return errGoogleComputeDelete
	}
	return nil
}

var errReviewedBody = errors.New("reviewed request body unavailable")

// applyReviewedBody replaces the request body with the client's encoding
// overlaid by the reviewed document bound to the request context, if any.
func applyReviewedBody(req *http.Request) error {
	reviewed, ok := req.Context().Value(reviewedBodyKey{}).(reviewedBody)
	if !ok {
		return nil
	}
	if req.Body == nil || req.Body == http.NoBody {
		return errReviewedBody
	}
	sentRaw, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return errReviewedBody
	}
	sent, okSent := decodeJSONValue(sentRaw)
	document, okReviewed := decodeJSONValue(reviewed.raw)
	if !okSent || !okReviewed {
		return errReviewedBody
	}
	if reviewed.field == "" {
		sent = overlayReviewedJSON(document, sent)
	} else {
		object, isObject := sent.(map[string]any)
		member, present := object[reviewed.field]
		if !isObject || !present {
			return errReviewedBody
		}
		object[reviewed.field] = overlayReviewedJSON(document, member)
	}
	body, err := json.Marshal(sent)
	if err != nil {
		return errReviewedBody
	}
	req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	return nil
}

// overlayReviewedJSON returns sent with every reviewed member it lacks
// restored, recursively through objects and equal-length lists.
func overlayReviewedJSON(reviewed, sent any) any {
	reviewedObject, isReviewedObject := reviewed.(map[string]any)
	sentObject, isSentObject := sent.(map[string]any)
	if isReviewedObject && isSentObject {
		out := make(map[string]any, len(reviewedObject)+len(sentObject))
		for key, value := range sentObject {
			out[key] = value
		}
		for key, value := range reviewedObject {
			if current, present := sentObject[key]; present {
				out[key] = overlayReviewedJSON(value, current)
			} else {
				out[key] = value
			}
		}
		return out
	}
	reviewedList, isReviewedList := reviewed.([]any)
	sentList, isSentList := sent.([]any)
	if isReviewedList && isSentList && len(reviewedList) == len(sentList) {
		out := make([]any, len(sentList))
		for index := range sentList {
			out[index] = overlayReviewedJSON(reviewedList[index], sentList[index])
		}
		return out
	}
	return sent
}

// decodeJSONValue decodes one JSON document keeping numbers exact.
func decodeJSONValue(raw []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil || decoder.More() {
		return nil, false
	}
	return value, true
}

// jsonValuesEqual compares two decoded JSON values (objects, lists, strings,
// json.Number, booleans and null) structurally.
func jsonValuesEqual(left, right any) bool {
	switch l := left.(type) {
	case map[string]any:
		r, ok := right.(map[string]any)
		if !ok || len(l) != len(r) {
			return false
		}
		for key, value := range l {
			other, present := r[key]
			if !present || !jsonValuesEqual(value, other) {
				return false
			}
		}
		return true
	case []any:
		r, ok := right.([]any)
		if !ok || len(l) != len(r) {
			return false
		}
		for index := range l {
			if !jsonValuesEqual(l[index], r[index]) {
				return false
			}
		}
		return true
	case string:
		r, ok := right.(string)
		return ok && l == r
	case json.Number:
		r, ok := right.(json.Number)
		return ok && l == r
	case float64:
		r, ok := right.(float64)
		return ok && l == r
	case bool:
		r, ok := right.(bool)
		return ok && l == r
	case nil:
		return right == nil
	}
	return false
}
