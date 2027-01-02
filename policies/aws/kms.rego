package tfsim.aws.kms

import rego.v1

# Helper function to detect delete-only operations
is_delete(rc) if {
	rc.change.actions == ["delete"]
}

is_delete(rc) if {
	rc.actions == ["delete"]
}

# Rule 12: Require automatic key rotation on symmetric AWS KMS keys
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_kms_key"
	not is_delete(rc)
	is_symmetric_kms_key(rc)
	not is_kms_rotation_unknown(rc)
	not has_kms_key_rotation(rc)
	violation := {
		"rule_id": "aws-kms-rotation",
		"severity": "MEDIUM",
		"message": sprintf("KMS key %s must have enable_key_rotation = true", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["enable_key_rotation"],
			"suggested_value": true,
			"description": "Set enable_key_rotation = true on the aws_kms_key resource",
		},
	}
}

is_symmetric_kms_key(rc) if {
	is_symmetric_key_usage(rc)
	is_symmetric_key_spec(rc)
}

is_symmetric_key_usage(rc) if {
	not has_key_usage(rc)
}

is_symmetric_key_usage(rc) if {
	rc.change.after.key_usage == null
}

is_symmetric_key_usage(rc) if {
	rc.change.after.key_usage == "ENCRYPT_DECRYPT"
}

has_key_usage(rc) if {
	_ := rc.change.after.key_usage
}

is_symmetric_key_spec(rc) if {
	not has_customer_master_key_spec(rc)
}

is_symmetric_key_spec(rc) if {
	rc.change.after.customer_master_key_spec == null
}

is_symmetric_key_spec(rc) if {
	rc.change.after.customer_master_key_spec == "SYMMETRIC_DEFAULT"
}

has_customer_master_key_spec(rc) if {
	_ := rc.change.after.customer_master_key_spec
}

is_kms_rotation_unknown(rc) if {
	rc.change.after_unknown == true
}

is_kms_rotation_unknown(rc) if {
	rc.change.after_unknown.enable_key_rotation == true
}

is_kms_rotation_unknown(rc) if {
	rc.change.after_unknown.key_usage == true
}

is_kms_rotation_unknown(rc) if {
	rc.change.after_unknown.customer_master_key_spec == true
}

has_kms_key_rotation(rc) if {
	rc.change.after.enable_key_rotation == true
}
