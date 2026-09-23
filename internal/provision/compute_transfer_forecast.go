// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"time"
	"unicode/utf8"
)

const MaxComputeTransferForecastBytes = 16 << 10

// ComputeTransferRoute forecasts total bytes in one direction, not bytes per
// second. Both endpoints belong to the deployment project for cost accounting.
type ComputeTransferRoute struct {
	Source      string `json:"sourceRegion"`
	Destination string `json:"destinationRegion"`
	Bytes       int64  `json:"bytes"`
}
type computeTransferForecastWire struct {
	Schema         string                 `json:"schema"`
	PlanSHA256     string                 `json:"planSha256"`
	Seconds        int64                  `json:"seconds"`
	InterzoneBytes int64                  `json:"interzoneBytes"`
	Routes         []ComputeTransferRoute `json:"routes"`
}

// ComputeTransferForecast binds explicit private VM traffic assumptions to a
// saved plan. It proves neither routing eligibility nor traffic completeness.
type ComputeTransferForecast struct {
	wire     computeTransferForecastWire
	region   string
	document []byte
}

func (f ComputeTransferForecast) JSON() []byte          { return bytes.Clone(f.document) }
func (f ComputeTransferForecast) Region() string        { return f.region }
func (f ComputeTransferForecast) InterzoneBytes() int64 { return f.wire.InterzoneBytes }
func (f ComputeTransferForecast) Routes() []ComputeTransferRoute {
	return append([]ComputeTransferRoute(nil), f.wire.Routes...)
}
func (f ComputeTransferForecast) ForPlan(p Plan, seconds int64, at time.Time) bool {
	r, err := p.Review(at)
	return err == nil && r.Validity == "current" && len(f.document) > 0 && f.wire.PlanSHA256 == r.DocumentSHA256 && seconds == f.wire.Seconds
}

var transferForecastRegion = regexp.MustCompile(`^[a-z]+(?:-[a-z]+)+[0-9]+$`)

// ParseComputeTransferForecast requires all fields and explicit zeros. Up to
// 32 unique directed routes may connect the reviewed home region to peers.
// The interzone total covers charged traffic in the home region, both directions.
func ParseComputeTransferForecast(raw []byte, p Plan, at time.Time) (ComputeTransferForecast, error) {
	fail := func() (ComputeTransferForecast, error) {
		return ComputeTransferForecast{}, rejected("invalid or mismatched Compute transfer forecast")
	}
	if len(raw) == 0 || len(raw) > MaxComputeTransferForecastBytes || !utf8.Valid(raw) || !json.Valid(raw) {
		return fail()
	}
	fields, ok := transferForecastObject(raw, "schema", "planSha256", "seconds", "interzoneBytes", "routes")
	if !ok {
		return fail()
	}
	var routes []json.RawMessage
	if json.Unmarshal(fields["routes"], &routes) != nil || len(routes) > 32 {
		return fail()
	}
	for _, route := range routes {
		if _, ok := transferForecastObject(route, "sourceRegion", "destinationRegion", "bytes"); !ok {
			return fail()
		}
	}
	var w computeTransferForecastWire
	if json.Unmarshal(raw, &w) != nil || w.Schema != "ComputeTransferForecastV1" || w.Seconds <= 0 || w.InterzoneBytes < 0 {
		return fail()
	}
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" || w.PlanSHA256 != r.DocumentSHA256 {
		return fail()
	}
	requests, err := p.NetworkRequests(at)
	if err != nil {
		return fail()
	}
	region := ""
	for _, request := range requests {
		if request.ResourceID != "subnet" {
			continue
		}
		if region != "" || request.Project != r.Project || request.Collection != "subnetworks" || !transferForecastRegion.MatchString(request.Region) {
			return fail()
		}
		region = request.Region
	}
	if region == "" {
		return fail()
	}
	seen := map[[2]string]bool{}
	for _, route := range w.Routes {
		key := [2]string{route.Source, route.Destination}
		if route.Bytes < 0 || route.Source == route.Destination || !transferForecastRegion.MatchString(route.Source) || !transferForecastRegion.MatchString(route.Destination) || (route.Source != region && route.Destination != region) || seen[key] {
			return fail()
		}
		seen[key] = true
	}
	sort.Slice(w.Routes, func(i, j int) bool {
		if w.Routes[i].Source != w.Routes[j].Source {
			return w.Routes[i].Source < w.Routes[j].Source
		}
		return w.Routes[i].Destination < w.Routes[j].Destination
	})
	canonical, err := json.Marshal(w)
	if err != nil {
		return fail()
	}
	return ComputeTransferForecast{w, region, canonical}, nil
}

// Inspect each object before typed decoding can accept duplicates or case aliases.
func transferForecastObject(raw []byte, names ...string) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	allowed := map[string]bool{}
	for _, name := range names {
		allowed[name] = true
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] || fields[key] != nil {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, false
		}
		fields[key] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(fields) != len(names) {
		return nil, false
	}
	_, err = d.Token()
	return fields, err == io.EOF
}
