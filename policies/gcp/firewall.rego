package tfsim.gcp.firewall

import rego.v1

# Helper function to detect delete-only operations
is_delete(rc) if {
	rc.change.actions == ["delete"]
}

is_delete(rc) if {
	rc.actions == ["delete"]
}

# Rule 28: Require firewall logging with full metadata on Google Compute Firewalls
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "google_compute_firewall"
	not is_delete(rc)
	not has_firewall_logging(rc)
	violation := {
		"rule_id": "gcp-firewall-log",
		"severity": "MEDIUM",
		"message": sprintf("Compute Firewall %s must enable log_config.metadata = \"INCLUDE_ALL_METADATA\"", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["log_config", "metadata"],
			"suggested_value": "INCLUDE_ALL_METADATA",
			"description": "Set log_config.metadata = \"INCLUDE_ALL_METADATA\" on the google_compute_firewall resource",
		},
	}
}

has_firewall_logging(rc) if {
	some cfg in rc.change.after.log_config
	cfg.metadata == "INCLUDE_ALL_METADATA"
}

# Advisory rule (no remediation metadata): valid replacement CIDRs depend on each
# organization's network topology, and auto-disabling a firewall could break other
# legitimate ports allowed on the same resource.
# Rule 29: Disallow public internet SSH (port 22) ingress on Google Compute Firewalls
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "google_compute_firewall"
	not is_delete(rc)
	not is_firewall_disabled(rc)
	not is_firewall_egress(rc)
	not is_firewall_field_unknown(rc)
	has_public_source_range(rc)
	firewall_allows_port(rc, 22)
	violation := {
		"rule_id": "gcp-firewall-ssh",
		"severity": "HIGH",
		"message": sprintf("Compute Firewall %s allows public SSH (port 22) ingress from the internet; restrict source_ranges to an IAP range (35.235.240.0/20) or corporate CIDR", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# Advisory rule (no remediation metadata): valid replacement CIDRs depend on each
# organization's network topology, and auto-disabling a firewall could break other
# legitimate ports allowed on the same resource.
# Rule 30: Disallow public internet RDP (port 3389) ingress on Google Compute Firewalls
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "google_compute_firewall"
	not is_delete(rc)
	not is_firewall_disabled(rc)
	not is_firewall_egress(rc)
	not is_firewall_field_unknown(rc)
	has_public_source_range(rc)
	firewall_allows_port(rc, 3389)
	violation := {
		"rule_id": "gcp-firewall-rdp",
		"severity": "HIGH",
		"message": sprintf("Compute Firewall %s allows public RDP (port 3389) ingress from the internet; restrict source_ranges to an IAP range (35.235.240.0/20) or corporate CIDR", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

is_firewall_disabled(rc) if {
	rc.change.after.disabled == true
}

is_firewall_egress(rc) if {
	upper(rc.change.after.direction) == "EGRESS"
}

is_firewall_field_unknown(rc) if {
	rc.change.after_unknown == true
}

is_firewall_field_unknown(rc) if {
	rc.change.after_unknown.disabled == true
}

is_firewall_field_unknown(rc) if {
	rc.change.after_unknown.direction == true
}

is_firewall_field_unknown(rc) if {
	rc.change.after_unknown.source_ranges == true
}

is_firewall_field_unknown(rc) if {
	rc.change.after_unknown.allow == true
}

is_allow_entry_unknown(rc, i) if {
	rc.change.after_unknown.allow[i] == true
}

is_allow_entry_unknown(rc, i) if {
	rc.change.after_unknown.allow[i].protocol == true
}

is_allow_entry_unknown(rc, i) if {
	rc.change.after_unknown.allow[i].ports == true
}

has_public_source_range(rc) if {
	some cidr in rc.change.after.source_ranges
	cidr in {"0.0.0.0/0", "::/0"}
}

firewall_allows_port(rc, port_num) if {
	some i, rule in rc.change.after.allow
	not is_allow_entry_unknown(rc, i)
	allow_exposes_port(rule, port_num)
}

allow_exposes_port(rule, _) if {
	lower(rule.protocol) == "all"
}

allow_exposes_port(rule, _) if {
	lower(rule.protocol) == "tcp"
	allow_has_no_ports(rule)
}

allow_exposes_port(rule, port_num) if {
	lower(rule.protocol) == "tcp"
	some spec in rule.ports
	port_spec_includes(spec, port_num)
}

allow_has_no_ports(rule) if {
	not rule.ports
}

allow_has_no_ports(rule) if {
	rule.ports == null
}

allow_has_no_ports(rule) if {
	count(rule.ports) == 0
}

port_spec_includes(spec, port_num) if {
	is_string(spec)
	to_number(trim_space(spec)) == port_num
}

port_spec_includes(spec, port_num) if {
	is_string(spec)
	parts := split(spec, "-")
	count(parts) == 2
	start := to_number(trim_space(parts[0]))
	end := to_number(trim_space(parts[1]))
	start <= port_num
	port_num <= end
}
