// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

// Pinned SDK full-response shapes; these grant no mutation capability.
var teardownMetricDescriptorShapes = map[string]map[string]string{
	"MetricDescriptor": {
		"description":            "string",
		"displayName":            "string",
		"labels":                 "list:LabelDescriptor",
		"launchStage":            "enum:MetricDescriptor.launchStage",
		"metadata":               "MetricDescriptorMetadata",
		"metricKind":             "enum:MetricDescriptor.metricKind",
		"monitoredResourceTypes": "list:string",
		"name":                   "string",
		"type":                   "string",
		"unit":                   "string",
		"valueType":              "enum:MetricDescriptor.valueType",
	},
	"LabelDescriptor": {
		"description": "string",
		"key":         "string",
		"valueType":   "enum:LabelDescriptor.valueType",
	},
	"MetricDescriptorMetadata": {
		"ingestDelay":                      "string",
		"launchStage":                      "enum:MetricDescriptorMetadata.launchStage",
		"samplePeriod":                     "string",
		"timeSeriesResourceHierarchyLevel": "list:enum:MetricDescriptorMetadata.timeSeriesResourceHierarchyLevel",
	},
}
var teardownMetricDescriptorEnums = map[string]map[string]string{
	"MetricDescriptor.launchStage": {
		"0": "LAUNCH_STAGE_UNSPECIFIED",
		"1": "UNIMPLEMENTED",
		"2": "PRELAUNCH",
		"3": "EARLY_ACCESS",
		"4": "ALPHA",
		"5": "BETA",
		"6": "GA",
		"7": "DEPRECATED",
	},
	"MetricDescriptor.metricKind": {
		"0": "METRIC_KIND_UNSPECIFIED",
		"1": "GAUGE",
		"2": "DELTA",
		"3": "CUMULATIVE",
	},
	"MetricDescriptor.valueType": {
		"0": "VALUE_TYPE_UNSPECIFIED",
		"1": "BOOL",
		"2": "INT64",
		"3": "DOUBLE",
		"4": "STRING",
		"5": "DISTRIBUTION",
		"6": "MONEY",
	},
	"LabelDescriptor.valueType": {
		"0": "STRING",
		"1": "BOOL",
		"2": "INT64",
	},
	"MetricDescriptorMetadata.launchStage": {
		"0": "LAUNCH_STAGE_UNSPECIFIED",
		"1": "UNIMPLEMENTED",
		"2": "PRELAUNCH",
		"3": "EARLY_ACCESS",
		"4": "ALPHA",
		"5": "BETA",
		"6": "GA",
		"7": "DEPRECATED",
	},
	"MetricDescriptorMetadata.timeSeriesResourceHierarchyLevel": {
		"0": "TIME_SERIES_RESOURCE_HIERARCHY_LEVEL_UNSPECIFIED",
		"1": "PROJECT",
		"2": "ORGANIZATION",
		"3": "FOLDER",
	},
}
