// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package pricing

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Fictional rates, not captured provider prices. Conversion is deliberately
// non-decimal to expose floating-point and base/usage-unit mistakes.
const fictionalCatalogExpression = `{
	"usageUnit":"GiBy.h", "usageUnitDescription":"gibibyte hour",
	"baseUnit":"By.s", "baseUnitDescription":"byte second",
	"baseUnitConversionFactor":3865470566400, "displayQuantity":1000,
	"tieredRates":[
	{"startUsageAmount":0,"unitPrice":{"currencyCode":"USD"}},
	{"startUsageAmount":10,"unitPrice":{"currencyCode":"USD","units":"0","nanos":1234567}},
	{"startUsageAmount":100,"unitPrice":{"currencyCode":"USD","nanos":1000000}}
	]
}`

func TestCatalogExpressionConservativeUnitsAndTiers(t *testing.T) {
	expression, err := ParseCatalogExpression([]byte(fictionalCatalogExpression))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		quantity, unit string
		want           int64
	}{
		{"0", "GiBy.h", 0},
		{"1", "GiBy.h", 1235},         // no free tier, per-line upward rounding
		{"1000", "GiBy.h", 1234567},   // displayQuantity is not a multiplier
		{"10000", "GiBy.h", 12345670}, // no volume discount
		{"0.000000001", "GiBy.h", 1},
		{"1e3", "GiBy.h", 1234567},
		{"3865470566400", "By.s", 1235}, // exactly one GiB-hour
		{"1", "By.s", 1},
	} {
		t.Run(tc.quantity+tc.unit, func(t *testing.T) {
			got, err := expression.ConservativeMicros(json.Number(tc.quantity), tc.unit)
			if err != nil || got != tc.want {
				t.Fatalf("got %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

func TestCatalogExpressionRejectsMalformedRates(t *testing.T) {
	cases := map[string]string{
		"null": "null", "array": "[]", "empty": "{}",
		"trailing":                 fictionalCatalogExpression + "{}",
		"duplicate":                strings.Replace(fictionalCatalogExpression, `"displayQuantity":1000`, `"displayQuantity":1000,"displayQuantity":1`, 1),
		"case folded":              strings.Replace(fictionalCatalogExpression, `"usageUnit"`, `"UsageUnit"`, 1),
		"unknown":                  strings.Replace(fictionalCatalogExpression, `"displayQuantity":1000`, `"discount":0`, 1),
		"unknown nested":           strings.Replace(fictionalCatalogExpression, `"units":"0"`, `"discount":0`, 1),
		"wrong level known field":  strings.Replace(fictionalCatalogExpression, `"units":"0"`, `"usageUnit":"h"`, 1),
		"duplicate nested":         strings.Replace(fictionalCatalogExpression, `"units":"0"`, `"units":"0","units":"1"`, 1),
		"currency":                 strings.ReplaceAll(fictionalCatalogExpression, "USD", "EUR"),
		"missing currency":         strings.ReplaceAll(fictionalCatalogExpression, `"currencyCode":"USD"`, `"units":"0"`),
		"missing conversion":       strings.Replace(fictionalCatalogExpression, `"baseUnitConversionFactor":3865470566400,`, "", 1),
		"zero conversion":          strings.Replace(fictionalCatalogExpression, "3865470566400", "0", 1),
		"string conversion":        strings.Replace(fictionalCatalogExpression, "3865470566400", `"3865470566400"`, 1),
		"negative conversion":      strings.Replace(fictionalCatalogExpression, "3865470566400", "-1", 1),
		"huge exponent":            strings.Replace(fictionalCatalogExpression, "3865470566400", "1e99999999", 1),
		"null display":             strings.Replace(fictionalCatalogExpression, `"displayQuantity":1000`, `"displayQuantity":null`, 1),
		"negative display":         strings.Replace(fictionalCatalogExpression, `"displayQuantity":1000`, `"displayQuantity":-1`, 1),
		"string display":           strings.Replace(fictionalCatalogExpression, `"displayQuantity":1000`, `"displayQuantity":"1000"`, 1),
		"negative start":           strings.Replace(fictionalCatalogExpression, `"startUsageAmount":10`, `"startUsageAmount":-1`, 1),
		"string start":             strings.Replace(fictionalCatalogExpression, `"startUsageAmount":10`, `"startUsageAmount":"10"`, 1),
		"duplicate start":          strings.Replace(fictionalCatalogExpression, `"startUsageAmount":10`, `"startUsageAmount":0`, 1),
		"unsorted":                 strings.Replace(fictionalCatalogExpression, `"startUsageAmount":10`, `"startUsageAmount":200`, 1),
		"negative nanos":           strings.Replace(fictionalCatalogExpression, `"nanos":1234567`, `"nanos":-1`, 1),
		"nanos overflow":           strings.Replace(fictionalCatalogExpression, `"nanos":1234567`, `"nanos":1000000000`, 1),
		"negative units":           strings.Replace(fictionalCatalogExpression, `"units":"0"`, `"units":"-1"`, 1),
		"numeric units":            strings.Replace(fictionalCatalogExpression, `"units":"0"`, `"units":1`, 1),
		"unit overflow":            strings.Replace(fictionalCatalogExpression, `"units":"0"`, `"units":"9223372036854775808"`, 1),
		"unit sign":                strings.Replace(fictionalCatalogExpression, `"units":"0"`, `"units":"+1"`, 1),
		"ambiguous unit":           strings.ReplaceAll(fictionalCatalogExpression, "GiBy.h", "GiBy.h "),
		"contradictory conversion": strings.ReplaceAll(fictionalCatalogExpression, "By.s", "GiBy.h"),
		"size":                     strings.Repeat(" ", 32769) + fictionalCatalogExpression,
		"encoding":                 strings.Replace(fictionalCatalogExpression, "gibibyte", string([]byte{0xff}), 1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCatalogExpression([]byte(input)); !errors.Is(err, ErrInvalidCatalogExpression) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestCatalogExpressionRejectsQuantitiesAndUnknownUnits(t *testing.T) {
	expression, err := ParseCatalogExpression([]byte(fictionalCatalogExpression))
	if err != nil {
		t.Fatal(err)
	}
	for _, quantity := range []json.Number{"", "-1", "NaN", "1/2", "null", "01", "1e999999", `"2"`, "true"} {
		if _, err := expression.ConservativeMicros(quantity, "GiBy.h"); !errors.Is(err, ErrInvalidCatalogExpression) {
			t.Fatalf("quantity %q: %v", quantity, err)
		}
	}
	for _, unit := range []string{"", "GBy.h", "GiBy.mo", "h", "by.s", "GiBy.h "} {
		if _, err := expression.ConservativeMicros("1", unit); !errors.Is(err, ErrInvalidCatalogExpression) {
			t.Fatalf("unit %q: %v", unit, err)
		}
	}
	if _, err := (CatalogExpression{}).ConservativeMicros("1", "h"); !errors.Is(err, ErrInvalidCatalogExpression) {
		t.Fatal(err)
	}
	if _, err := expression.ConservativeMicros("1e64", "GiBy.h"); !errors.Is(err, ErrUnrepresentableCost) {
		t.Fatal(err)
	}
}

func TestCatalogExpressionExactIntegerBoundary(t *testing.T) {
	expression, err := ParseCatalogExpression([]byte(`{"usageUnit":"h","baseUnit":"h","baseUnitConversionFactor":1,"tieredRates":[{"unitPrice":{"currencyCode":"USD","nanos":1000}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, quantity := range []json.Number{"9223372036854775807", "9223372036854775806.1"} {
		got, err := expression.ConservativeMicros(quantity, "h")
		if err != nil || got != math.MaxInt64 {
			t.Fatalf("got %d, %v", got, err)
		}
	}
	if _, err := expression.ConservativeMicros("9223372036854775807.1", "h"); !errors.Is(err, ErrUnrepresentableCost) {
		t.Fatal(err)
	}
}

func TestCatalogExpressionDetachedAndConcurrent(t *testing.T) {
	encoded := []byte(fictionalCatalogExpression)
	expression, err := ParseCatalogExpression(encoded)
	if err != nil {
		t.Fatal(err)
	}
	for index := range encoded {
		encoded[index] = 0
	}
	var group sync.WaitGroup
	for range 10 {
		group.Go(func() {
			for range 20 {
				got, err := expression.ConservativeMicros("3865470566400", "By.s")
				if err != nil || got != 1235 {
					t.Errorf("got %d, %v", got, err)
				}
			}
		})
	}
	group.Wait()
}

func TestCatalogExpressionWholeUSDAndFreeUsage(t *testing.T) {
	for _, tc := range []struct {
		price string
		start int
		want  int64
	}{
		{`{"currencyCode":"USD","units":"12","nanos":345678901}`, 20, 12345679},
		{`{"currencyCode":"USD"}`, 0, 0},
	} {
		input := `{"usageUnit":"count","baseUnit":"count","baseUnitConversionFactor":1,"tieredRates":[{"startUsageAmount":` + strconv.Itoa(tc.start) + `,"unitPrice":` + tc.price + `}]}`
		expression, err := ParseCatalogExpression([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		got, err := expression.ConservativeMicros("1", "count")
		if err != nil || got != tc.want {
			t.Fatalf("got %d, %v; want %d", got, err, tc.want)
		}
	}
	for _, tiers := range []string{`[]`, `null`, strings.Repeat(`{"unitPrice":{"currencyCode":"USD"}},`, 128) + `{"unitPrice":{"currencyCode":"USD"}}`} {
		if tiers != `[]` && tiers != `null` {
			tiers = "[" + tiers + "]"
		}
		input := `{"usageUnit":"count","baseUnit":"count","baseUnitConversionFactor":1,"tieredRates":` + tiers + `}`
		if _, err := ParseCatalogExpression([]byte(input)); !errors.Is(err, ErrInvalidCatalogExpression) {
			t.Fatal(err)
		}
	}
}
