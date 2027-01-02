package tfsim.aws.logging

import rego.v1

# Helper function to detect delete-only operations
is_delete(rc) if {
	rc.change.actions == ["delete"]
}

is_delete(rc) if {
	rc.actions == ["delete"]
}

# Rule 13: Require log file validation on AWS CloudTrail trails
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_cloudtrail"
	not is_delete(rc)
	not is_cloudtrail_log_validation_unknown(rc)
	not has_cloudtrail_log_validation(rc)
	violation := {
		"rule_id": "aws-cloudtrail-log-validation",
		"severity": "HIGH",
		"message": sprintf("CloudTrail trail %s must have enable_log_file_validation = true", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["enable_log_file_validation"],
			"suggested_value": true,
			"description": "Set enable_log_file_validation = true on the aws_cloudtrail resource",
		},
	}
}

is_cloudtrail_log_validation_unknown(rc) if {
	rc.change.after_unknown.enable_log_file_validation == true
}

has_cloudtrail_log_validation(rc) if {
	rc.change.after.enable_log_file_validation == true
}

# Rule 14: Require >= 90 days retention on AWS CloudWatch log groups
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_cloudwatch_log_group"
	not is_delete(rc)
	not is_cloudwatch_log_retention_unknown(rc)
	not has_cloudwatch_log_retention(rc)
	violation := {
		"rule_id": "aws-cloudwatch-log-retention",
		"severity": "HIGH",
		"message": sprintf("CloudWatch log group %s must set retention_in_days >= 90", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["retention_in_days"],
			"suggested_value": 90,
			"description": "Set retention_in_days = 90 on the aws_cloudwatch_log_group resource",
		},
	}
}

is_cloudwatch_log_retention_unknown(rc) if {
	rc.change.after_unknown.retention_in_days == true
}

has_cloudwatch_log_retention(rc) if {
	is_number(rc.change.after.retention_in_days)
	rc.change.after.retention_in_days >= 90
}
