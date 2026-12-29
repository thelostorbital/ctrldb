// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

// Pinned SDK Operation shapes for persisted teardown mutation responses.
var teardownDeleteOperationShapes = map[string]map[string]string{
	"Operation": {
		"clientOperationId":                    "string",
		"creationTimestamp":                    "string",
		"description":                          "string",
		"endTime":                              "string",
		"error":                                "Operation.ErrorValue",
		"getHealthOperationMetadata":           "GetHealthOperationMetadata",
		"getVersionOperationMetadata":          "GetVersionOperationMetadata",
		"httpErrorMessage":                     "string",
		"httpErrorStatusCode":                  "integer",
		"id":                                   "integer-string",
		"insertTime":                           "string",
		"instancesBulkInsertOperationMetadata": "InstancesBulkInsertOperationMetadata",
		"kind":                                 "string",
		"name":                                 "string",
		"operationGroupId":                     "string",
		"operationType":                        "string",
		"progress":                             "integer",
		"region":                               "string",
		"selfLink":                             "string",
		"setCommonInstanceMetadataOperationMetadata": "SetCommonInstanceMetadataOperationMetadata",
		"startTime":     "string",
		"status":        "enum:Operation.status",
		"statusMessage": "string",
		"targetId":      "integer-string",
		"targetLink":    "string",
		"user":          "string",
		"warnings":      "list:Operation.WarningsValueListEntry",
		"zone":          "string",
	},
	"Operation.ErrorValue": {
		"errors": "list:Operation.ErrorValue.ErrorsValueListEntry",
	},
	"GetHealthOperationMetadata": {
		"healthInfo": "GetHealthOperationMetadataHealthInfo",
	},
	"GetVersionOperationMetadata": {
		"inlineSbomInfo": "GetVersionOperationMetadataSbomInfo",
	},
	"InstancesBulkInsertOperationMetadata": {
		"perLocationStatus": "InstancesBulkInsertOperationMetadata.PerLocationStatusValue",
	},
	"SetCommonInstanceMetadataOperationMetadata": {
		"clientOperationId":     "string",
		"perLocationOperations": "SetCommonInstanceMetadataOperationMetadata.PerLocationOperationsValue",
	},
	"Operation.WarningsValueListEntry": {
		"code":    "enum:Operation.WarningsValueListEntry.code",
		"data":    "list:Operation.WarningsValueListEntry.DataValueListEntry",
		"message": "string",
	},
	"Operation.ErrorValue.ErrorsValueListEntry": {
		"code":         "string",
		"errorDetails": "list:Operation.ErrorValue.ErrorsValueListEntry.ErrorDetailsValueListEntry",
		"location":     "string",
		"message":      "string",
	},
	"GetHealthOperationMetadataHealthInfo": {
		"availabilitySloStatus": "enum:GetHealthOperationMetadataHealthInfo.availabilitySloStatus",
		"healthStatus":          "enum:GetHealthOperationMetadataHealthInfo.healthStatus",
		"repairCategory":        "enum:GetHealthOperationMetadataHealthInfo.repairCategory",
		"unhealthyReason":       "enum:GetHealthOperationMetadataHealthInfo.unhealthyReason",
		"updateTime":            "string",
	},
	"GetVersionOperationMetadataSbomInfo": {
		"currentComponentVersions": "GetVersionOperationMetadataSbomInfo.CurrentComponentVersionsValue",
		"targetComponentVersions":  "GetVersionOperationMetadataSbomInfo.TargetComponentVersionsValue",
	},
	"InstancesBulkInsertOperationMetadata.PerLocationStatusValue": {
		"$map": "BulkInsertOperationStatus",
	},
	"SetCommonInstanceMetadataOperationMetadata.PerLocationOperationsValue": {
		"$map": "SetCommonInstanceMetadataOperationMetadataPerLocationOperationInfo",
	},
	"Operation.WarningsValueListEntry.DataValueListEntry": {
		"key":   "string",
		"value": "string",
	},
	"Operation.ErrorValue.ErrorsValueListEntry.ErrorDetailsValueListEntry": {
		"errorInfo":        "ErrorInfo",
		"help":             "Help",
		"localizedMessage": "LocalizedMessage",
		"quotaInfo":        "QuotaExceededInfo",
	},
	"GetVersionOperationMetadataSbomInfo.CurrentComponentVersionsValue": {
		"$map": "string",
	},
	"GetVersionOperationMetadataSbomInfo.TargetComponentVersionsValue": {
		"$map": "string",
	},
	"BulkInsertOperationStatus": {
		"createdVmCount":        "integer",
		"deletedVmCount":        "integer",
		"failedToCreateVmCount": "integer",
		"status":                "enum:BulkInsertOperationStatus.status",
		"targetVmCount":         "integer",
	},
	"SetCommonInstanceMetadataOperationMetadataPerLocationOperationInfo": {
		"error": "Status",
		"state": "enum:SetCommonInstanceMetadataOperationMetadataPerLocationOperationInfo.state",
	},
	"ErrorInfo": {
		"domain":    "string",
		"metadatas": "ErrorInfo.MetadatasValue",
		"reason":    "string",
	},
	"Help": {
		"links": "list:HelpLink",
	},
	"LocalizedMessage": {
		"locale":  "string",
		"message": "string",
	},
	"QuotaExceededInfo": {
		"dimensions":    "QuotaExceededInfo.DimensionsValue",
		"futureLimit":   "double",
		"limit":         "double",
		"limitName":     "string",
		"metricName":    "string",
		"rolloutStatus": "enum:QuotaExceededInfo.rolloutStatus",
	},
	"Status": {
		"code":    "integer",
		"details": "list:Status.DetailsValueListEntry",
		"message": "string",
	},
	"ErrorInfo.MetadatasValue": {
		"$map": "string",
	},
	"HelpLink": {
		"description": "string",
		"url":         "string",
	},
	"QuotaExceededInfo.DimensionsValue": {
		"$map": "string",
	},
	"Status.DetailsValueListEntry": {
		"$map": "any",
	},
}
var teardownDeleteOperationEnums = map[string]map[string]string{
	"Operation.status": {
		"0": "DONE",
		"1": "PENDING",
		"2": "RUNNING",
	},
	"Operation.WarningsValueListEntry.code": {
		"0":  "CLEANUP_FAILED",
		"1":  "DEPRECATED_RESOURCE_USED",
		"2":  "DEPRECATED_TYPE_USED",
		"3":  "DISK_SIZE_LARGER_THAN_IMAGE_SIZE",
		"4":  "EXPERIMENTAL_TYPE_USED",
		"5":  "EXTERNAL_API_WARNING",
		"6":  "FIELD_VALUE_OVERRIDEN",
		"7":  "INJECTED_KERNELS_DEPRECATED",
		"8":  "INVALID_HEALTH_CHECK_FOR_DYNAMIC_WIEGHTED_LB",
		"9":  "LARGE_DEPLOYMENT_WARNING",
		"10": "LIST_OVERHEAD_QUOTA_EXCEED",
		"11": "MISSING_TYPE_DEPENDENCY",
		"12": "NEXT_HOP_ADDRESS_NOT_ASSIGNED",
		"13": "NEXT_HOP_CANNOT_IP_FORWARD",
		"14": "NEXT_HOP_INSTANCE_HAS_NO_IPV6_INTERFACE",
		"15": "NEXT_HOP_INSTANCE_NOT_FOUND",
		"16": "NEXT_HOP_INSTANCE_NOT_ON_NETWORK",
		"17": "NEXT_HOP_NOT_RUNNING",
		"18": "NOT_CRITICAL_ERROR",
		"19": "NO_RESULTS_ON_PAGE",
		"20": "PARTIAL_SUCCESS",
		"21": "QUOTA_INFO_UNAVAILABLE",
		"22": "REQUIRED_TOS_AGREEMENT",
		"23": "RESOURCE_IN_USE_BY_OTHER_RESOURCE_WARNING",
		"24": "RESOURCE_NOT_DELETED",
		"25": "SCHEMA_VALIDATION_IGNORED",
		"26": "SINGLE_INSTANCE_PROPERTY_TEMPLATE",
		"27": "UNDECLARED_PROPERTIES",
		"28": "UNREACHABLE",
	},
	"GetHealthOperationMetadataHealthInfo.availabilitySloStatus": {
		"0": "AVAILABILITY_SLO_STATUS_IN_SLO",
		"1": "AVAILABILITY_SLO_STATUS_OUT_OF_SLO",
		"2": "AVAILABILITY_SLO_STATUS_SLO_UNKNOWN",
		"3": "AVAILABILITY_SLO_STATUS_UNSPECIFIED",
	},
	"GetHealthOperationMetadataHealthInfo.healthStatus": {
		"0": "HEALTH_STATUS_HEALTHY",
		"1": "HEALTH_STATUS_UNHEALTHY",
		"2": "HEALTH_STATUS_UNSPECIFIED",
	},
	"GetHealthOperationMetadataHealthInfo.repairCategory": {
		"0": "REPAIR_CATEGORY_CRITICAL_FAILURE",
		"1": "REPAIR_CATEGORY_EMERGENT_MAINTENANCE",
		"2": "REPAIR_CATEGORY_PLANNED_MAINTENANCE",
		"3": "REPAIR_CATEGORY_UNSPECIFIED",
		"4": "REPAIR_CATEGORY_USER_REPORTED_FAULT",
	},
	"GetHealthOperationMetadataHealthInfo.unhealthyReason": {
		"0": "UNHEALTHY_REASON_PENDING_USER_APPROVAL",
		"1": "UNHEALTHY_REASON_REPAIRING",
		"2": "UNHEALTHY_REASON_UNSCHEDULABLE",
		"3": "UNHEALTHY_REASON_UNSPECIFIED",
	},
	"BulkInsertOperationStatus.status": {
		"0": "CREATING",
		"1": "DONE",
		"2": "ROLLING_BACK",
		"3": "STATUS_UNSPECIFIED",
	},
	"SetCommonInstanceMetadataOperationMetadataPerLocationOperationInfo.state": {
		"0": "ABANDONED",
		"1": "DONE",
		"2": "FAILED",
		"3": "PROPAGATED",
		"4": "PROPAGATING",
		"5": "UNSPECIFIED",
	},
	"QuotaExceededInfo.rolloutStatus": {
		"0": "IN_PROGRESS",
		"1": "ROLLOUT_STATUS_UNSPECIFIED",
	},
}
