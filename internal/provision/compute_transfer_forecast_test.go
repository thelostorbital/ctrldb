// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func transferForecastFixture(t *testing.T) (Plan, time.Time, []byte) {
	t.Helper()
	p, at, _ := storageForecastFixture(t)
	r, err := p.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(computeTransferForecastWire{"ComputeTransferForecastV1", r.DocumentSHA256, 3600, 100, []ComputeTransferRoute{{"us-east1", "us-central1", 300}, {"us-central1", "us-east1", 200}}})
	if err != nil {
		t.Fatal(err)
	}
	return p, at, raw
}
func TestComputeTransferForecastCanonicalBindingAndCopies(t *testing.T) {
	p, at, raw := transferForecastFixture(t)
	f, err := ParseComputeTransferForecast(raw, p, at)
	if err != nil {
		t.Fatal(err)
	}
	if f.Region() != "us-central1" || f.InterzoneBytes() != 100 || f.Routes()[0].Source != "us-central1" || f.Routes()[0].Bytes != 200 || f.Routes()[1].Bytes != 300 {
		t.Fatal("lost assumptions")
	}
	if !f.ForPlan(p, 3600, at) || f.ForPlan(p, 3601, at) || f.ForPlan(Plan{}, 3600, at) || f.ForPlan(p, 3600, at.Add(time.Hour)) {
		t.Fatal("escaped binding")
	}
	copy := f.JSON()
	copy[0] = 0
	routes := f.Routes()
	routes[0].Bytes = 0
	if !json.Valid(f.JSON()) || f.Routes()[0].Bytes != 200 {
		t.Fatal("aliased input")
	}
	again, err := ParseComputeTransferForecast(f.JSON(), p, at)
	if err != nil || !bytes.Equal(again.JSON(), f.JSON()) {
		t.Fatal("unstable canonical encoding", err)
	}
}
func TestComputeTransferForecastRefusesAmbiguousPartialAndInvalid(t *testing.T) {
	p, at, raw := transferForecastFixture(t)
	for _, nested := range []bool{false, true} {
		fields := []string{"schema", "planSha256", "seconds", "interzoneBytes", "routes"}
		if nested {
			fields = []string{"sourceRegion", "destinationRegion", "bytes"}
		}
		for _, field := range fields {
			for _, fault := range []string{"missing", "null", "duplicate", "case", "unknown"} {
				t.Run(field+"/"+fault, func(t *testing.T) {
					var root map[string]json.RawMessage
					if json.Unmarshal(raw, &root) != nil {
						t.Fatal("fixture")
					}
					object := root
					var routes []json.RawMessage
					if nested {
						if json.Unmarshal(root["routes"], &routes) != nil {
							t.Fatal("routes")
						}
						object = map[string]json.RawMessage{}
						if json.Unmarshal(routes[0], &object) != nil {
							t.Fatal("route")
						}
					}
					original := object[field]
					switch fault {
					case "missing":
						delete(object, field)
					case "null":
						object[field] = []byte("null")
					case "case":
						delete(object, field)
						object[strings.ToUpper(field)] = original
					case "unknown":
						object["discount"] = []byte("0")
					}
					b, err := json.Marshal(object)
					if err != nil {
						t.Fatal(err)
					}
					if fault == "duplicate" {
						b = append([]byte(`{"`+field+`":`+string(original)+`,`), b[1:]...)
					}
					if nested {
						routes[0] = b
						root["routes"], err = json.Marshal(routes)
						if err != nil {
							t.Fatal(err)
						}
						b, err = json.Marshal(root)
						if err != nil {
							t.Fatal(err)
						}
					}
					if got, err := ParseComputeTransferForecast(b, p, at); err == nil || got.JSON() != nil {
						t.Fatal("ambiguous accepted")
					}
				})
			}
		}
	}
	for _, change := range []func(*computeTransferForecastWire){
		func(w *computeTransferForecastWire) { w.Seconds = 0 }, func(w *computeTransferForecastWire) { w.InterzoneBytes = -1 }, func(w *computeTransferForecastWire) { w.Routes[0].Bytes = -1 },
		func(w *computeTransferForecastWire) { w.PlanSHA256 = strings.Repeat("f", 64) }, func(w *computeTransferForecastWire) { w.Routes[0].Source = w.Routes[0].Destination },
		func(w *computeTransferForecastWire) { w.Routes[0].Source = "global" }, func(w *computeTransferForecastWire) { w.Routes[0].Destination = "us-west1" },
		func(w *computeTransferForecastWire) { w.Routes = append(w.Routes, w.Routes[0]) }, func(w *computeTransferForecastWire) { w.Routes = make([]ComputeTransferRoute, 33) },
	} {
		var w computeTransferForecastWire
		if json.Unmarshal(raw, &w) != nil {
			t.Fatal("fixture")
		}
		change(&w)
		b, _ := json.Marshal(w)
		if _, err := ParseComputeTransferForecast(b, p, at); err == nil {
			t.Fatal("bad forecast accepted")
		}
	}
	for _, b := range [][]byte{nil, []byte(`null`), []byte(`[]`), append(raw, raw...), bytes.Replace(raw, []byte(`"bytes":300`), []byte(`"bytes":1.5`), 1), bytes.Replace(raw, []byte(`"bytes":300`), []byte(`"bytes":9223372036854775808`), 1), append(bytes.Repeat([]byte(" "), MaxComputeTransferForecastBytes), raw...)} {
		if _, err := ParseComputeTransferForecast(b, p, at); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if _, err := ParseComputeTransferForecast(raw, p, at.Add(time.Hour)); err == nil {
		t.Fatal("expired plan")
	}
}
