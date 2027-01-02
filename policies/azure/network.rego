package tfsim.azure.network

import rego.v1

# Helper function to detect delete-only operations
is_delete(rc) if {
	rc.change.actions == ["delete"]
}

is_delete(rc) if {
	rc.actions == ["delete"]
}

# Rule 29: Disallow public inbound SSH (port 22) on Azure Network Security Groups and Rules.
# Intentionally advisory-only (no remediation metadata) because safe replacement source CIDRs
# depend on each team's bastion or corporate network topology and auto-patching could cause lockouts.
deny contains violation if {
	some rc in input.resource_changes
	rc.type in ["azurerm_network_security_group", "azurerm_network_security_rule"]
	not is_delete(rc)
	exposes_public_port(rc, 22)
	violation := {
		"rule_id": "azure-nsg-ssh",
		"severity": "HIGH",
		"message": sprintf("Azure Network Security Group rule %s allows inbound SSH (port 22) from public internet; restrict source_address_prefix or source_address_prefixes to trusted bastion or corporate CIDR ranges", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# Rule 30: Disallow public inbound RDP (port 3389) on Azure Network Security Groups and Rules.
# Intentionally advisory-only (no remediation metadata) because safe replacement source CIDRs
# depend on each team's bastion or corporate network topology and auto-patching could cause lockouts.
deny contains violation if {
	some rc in input.resource_changes
	rc.type in ["azurerm_network_security_group", "azurerm_network_security_rule"]
	not is_delete(rc)
	exposes_public_port(rc, 3389)
	violation := {
		"rule_id": "azure-nsg-rdp",
		"severity": "HIGH",
		"message": sprintf("Azure Network Security Group rule %s allows inbound RDP (port 3389) from public internet; restrict source_address_prefix or source_address_prefixes to trusted bastion or corporate CIDR ranges", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

exposes_public_port(rc, target_port) if {
	rc.type == "azurerm_network_security_group"
	not is_nsg_rules_collection_unknown(rc)
	some i, rule in rc.change.after.security_rule
	not is_inline_rule_unknown(rc, i)
	rule_exposes_public_port(rule, target_port)
}

exposes_public_port(rc, target_port) if {
	rc.type == "azurerm_network_security_rule"
	not is_standalone_rule_unknown(rc)
	rule := rc.change.after
	rule_exposes_public_port(rule, target_port)
}

is_nsg_rules_collection_unknown(rc) if {
	rc.change.after_unknown == true
}

is_nsg_rules_collection_unknown(rc) if {
	rc.change.after_unknown.security_rule == true
}

is_inline_rule_unknown(rc, i) if {
	rc.type == "azurerm_network_security_group"
	rc.change.after_unknown.security_rule[i] == true
}

is_inline_rule_unknown(rc, i) if {
	rc.type == "azurerm_network_security_group"
	u := rc.change.after_unknown.security_rule[i]
	has_unknown_rule_attr(u)
}

is_standalone_rule_unknown(rc) if {
	rc.change.after_unknown == true
}

is_standalone_rule_unknown(rc) if {
	rc.type == "azurerm_network_security_rule"
	has_unknown_rule_attr(rc.change.after_unknown)
}

is_unknown_value(v) if {
	v == true
}

is_unknown_value(v) if {
	is_array(v)
	some item in v
	item == true
}

has_unknown_rule_attr(u) if {
	is_unknown_value(u.direction)
}

has_unknown_rule_attr(u) if {
	is_unknown_value(u.access)
}

has_unknown_rule_attr(u) if {
	is_unknown_value(u.protocol)
}

has_unknown_rule_attr(u) if {
	is_unknown_value(u.source_address_prefix)
}

has_unknown_rule_attr(u) if {
	is_unknown_value(u.source_address_prefixes)
}

has_unknown_rule_attr(u) if {
	is_unknown_value(u.destination_port_range)
}

has_unknown_rule_attr(u) if {
	is_unknown_value(u.destination_port_ranges)
}

rule_exposes_public_port(rule, target_port) if {
	is_string(rule.direction)
	lower(rule.direction) == "inbound"
	is_string(rule.access)
	lower(rule.access) == "allow"
	is_string(rule.protocol)
	lower(rule.protocol) in {"tcp", "*"}
	has_public_source(rule)
	has_matching_destination_port(rule, target_port)
}

has_public_source(rule) if {
	is_string(rule.source_address_prefix)
	is_public_source_prefix(rule.source_address_prefix)
}

has_public_source(rule) if {
	some prefix in rule.source_address_prefixes
	is_string(prefix)
	is_public_source_prefix(prefix)
}

is_public_source_prefix(prefix) if {
	lower(trim_space(prefix)) in {"*", "internet", "0.0.0.0/0", "::/0", "any"}
}

has_matching_destination_port(rule, target_port) if {
	port_matches(rule.destination_port_range, target_port)
}

has_matching_destination_port(rule, target_port) if {
	some spec in rule.destination_port_ranges
	port_matches(spec, target_port)
}

port_matches(spec, _) if {
	is_string(spec)
	trim_space(spec) == "*"
}

port_matches(spec, target_port) if {
	is_string(spec)
	trim_space(spec) == sprintf("%d", [target_port])
}

port_matches(spec, target_port) if {
	is_string(spec)
	parts := split(spec, "-")
	count(parts) == 2
	start := to_number(trim_space(parts[0]))
	end := to_number(trim_space(parts[1]))
	start <= target_port
	target_port <= end
}
