package tfsim.aws.vpc

import rego.v1

# Helper function to detect delete-only operations
is_delete(rc) if {
	rc.change.actions == ["delete"]
}

is_delete(rc) if {
	rc.actions == ["delete"]
}

# Rule 13: Disallow public SSH (port 22) ingress on AWS security groups.
# Advisory only (remediation intentionally omitted): replacing 0.0.0.0/0 or ::/0
# requires team-specific network intent (such as corporate VPN, bastion, or VPC
# CIDR ranges) and cannot be safely guessed without risking administrative lockout.
deny contains violation if {
	some rc in input.resource_changes
	rc.type in ["aws_security_group", "aws_vpc_security_group_ingress_rule"]
	not is_delete(rc)
	exposes_public_port(rc, 22)
	violation := {
		"rule_id": "aws-sg-no-public-ssh",
		"severity": "HIGH",
		"message": sprintf("AWS security group resource %s must not allow public SSH (port 22) ingress from 0.0.0.0/0 or ::/0", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# Rule 14: Disallow public RDP (port 3389) ingress on AWS security groups.
# Advisory only (remediation intentionally omitted): replacing 0.0.0.0/0 or ::/0
# requires team-specific network intent (such as corporate VPN, bastion, or VPC
# CIDR ranges) and cannot be safely guessed without risking administrative lockout.
deny contains violation if {
	some rc in input.resource_changes
	rc.type in ["aws_security_group", "aws_vpc_security_group_ingress_rule"]
	not is_delete(rc)
	exposes_public_port(rc, 3389)
	violation := {
		"rule_id": "aws-sg-no-public-rdp",
		"severity": "HIGH",
		"message": sprintf("AWS security group resource %s must not allow public RDP (port 3389) ingress from 0.0.0.0/0 or ::/0", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# Inline ingress rules on aws_security_group
exposes_public_port(rc, target_port) if {
	rc.type == "aws_security_group"
	not is_sg_ingress_unknown(rc)
	some i, rule in rc.change.after.ingress
	not is_sg_ingress_rule_unknown(rc, i)
	sg_ingress_is_public(rule)
	sg_ingress_matches_port(rule, target_port)
}

# Standalone AWS v5 aws_vpc_security_group_ingress_rule resources
exposes_public_port(rc, target_port) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	not is_standalone_ingress_cidr_or_proto_unknown(rc)
	after := rc.change.after
	standalone_ingress_is_public(after)
	standalone_ingress_matches_port(rc, after, target_port)
}

# Public CIDR checks for aws_security_group inline ingress
sg_ingress_is_public(rule) if {
	some cidr in rule.cidr_blocks
	cidr == "0.0.0.0/0"
}

sg_ingress_is_public(rule) if {
	some cidr in rule.ipv6_cidr_blocks
	cidr == "::/0"
}

# Protocol and port-range checks for aws_security_group inline ingress
sg_ingress_matches_port(rule, _) if {
	rule.protocol == "-1"
}

sg_ingress_matches_port(rule, target_port) if {
	is_tcp_protocol(rule.protocol)
	port_in_range(rule.from_port, rule.to_port, target_port)
}

# Public CIDR checks for aws_vpc_security_group_ingress_rule
standalone_ingress_is_public(after) if {
	after.cidr_ipv4 == "0.0.0.0/0"
}

standalone_ingress_is_public(after) if {
	after.cidr_ipv6 == "::/0"
}

# Protocol and port-range checks for aws_vpc_security_group_ingress_rule
standalone_ingress_matches_port(_, after, _) if {
	after.ip_protocol == "-1"
}

standalone_ingress_matches_port(rc, after, target_port) if {
	not is_standalone_ingress_ports_unknown(rc)
	is_tcp_protocol(after.ip_protocol)
	port_in_range(after.from_port, after.to_port, target_port)
}

is_tcp_protocol(proto) if {
	is_string(proto)
	lower(proto) in ["tcp", "6"]
}

port_in_range(from_port, to_port, target_port) if {
	is_number(from_port)
	is_number(to_port)
	from_port <= target_port
	to_port >= target_port
}

# after_unknown guards for aws_security_group
is_sg_ingress_unknown(rc) if {
	rc.type == "aws_security_group"
	rc.change.after_unknown.ingress == true
}

is_sg_ingress_unknown(rc) if {
	rc.type == "aws_security_group"
	rc.after_unknown.ingress == true
}

is_sg_ingress_rule_unknown(rc, i) if {
	rc.type == "aws_security_group"
	unknown_rule := rc.change.after_unknown.ingress[i]
	sg_rule_attr_unknown(unknown_rule)
}

is_sg_ingress_rule_unknown(rc, i) if {
	rc.type == "aws_security_group"
	unknown_rule := rc.after_unknown.ingress[i]
	sg_rule_attr_unknown(unknown_rule)
}

sg_rule_attr_unknown(unknown_rule) if {
	unknown_rule.cidr_blocks == true
}

sg_rule_attr_unknown(unknown_rule) if {
	unknown_rule.ipv6_cidr_blocks == true
}

sg_rule_attr_unknown(unknown_rule) if {
	unknown_rule.protocol == true
}

sg_rule_attr_unknown(unknown_rule) if {
	unknown_rule.from_port == true
}

sg_rule_attr_unknown(unknown_rule) if {
	unknown_rule.to_port == true
}

# after_unknown guards for aws_vpc_security_group_ingress_rule
is_standalone_ingress_cidr_or_proto_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.change.after_unknown.cidr_ipv4 == true
}

is_standalone_ingress_cidr_or_proto_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.change.after_unknown.cidr_ipv6 == true
}

is_standalone_ingress_cidr_or_proto_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.change.after_unknown.ip_protocol == true
}

is_standalone_ingress_cidr_or_proto_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.after_unknown.cidr_ipv4 == true
}

is_standalone_ingress_cidr_or_proto_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.after_unknown.cidr_ipv6 == true
}

is_standalone_ingress_cidr_or_proto_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.after_unknown.ip_protocol == true
}

is_standalone_ingress_ports_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.change.after_unknown.from_port == true
}

is_standalone_ingress_ports_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.change.after_unknown.to_port == true
}

is_standalone_ingress_ports_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.after_unknown.from_port == true
}

is_standalone_ingress_ports_unknown(rc) if {
	rc.type == "aws_vpc_security_group_ingress_rule"
	rc.after_unknown.to_port == true
}
