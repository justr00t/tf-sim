package tfsim.aws.dynamodb

import rego.v1

# Helper function to detect delete-only operations
is_delete(rc) if {
	rc.change.actions == ["delete"]
}

is_delete(rc) if {
	rc.actions == ["delete"]
}

# Rule 13: Require point-in-time recovery on AWS DynamoDB tables
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_dynamodb_table"
	not is_delete(rc)
	not has_dynamodb_pitr(rc)
	violation := {
		"rule_id": "aws-dynamodb-pitr",
		"severity": "HIGH",
		"message": sprintf("DynamoDB table %s must enable point_in_time_recovery.enabled = true", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["point_in_time_recovery", "enabled"],
			"suggested_value": true,
			"description": "Set point_in_time_recovery.enabled = true on the aws_dynamodb_table resource",
		},
	}
}

has_dynamodb_pitr(rc) if {
	some pitr in rc.change.after.point_in_time_recovery
	pitr.enabled == true
}

has_dynamodb_pitr(rc) if {
	rc.change.after_unknown.point_in_time_recovery == true
}

has_dynamodb_pitr(rc) if {
	some pitr in rc.change.after_unknown.point_in_time_recovery
	pitr.enabled == true
}
