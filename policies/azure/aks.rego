package tfsim.azure.aks

import rego.v1

# Helper function to detect delete-only operations
is_delete(rc) if {
	rc.change.actions == ["delete"]
}

is_delete(rc) if {
	rc.actions == ["delete"]
}

# Require Kubernetes RBAC enabled on Azure Kubernetes Service (AKS) clusters
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_kubernetes_cluster"
	not is_delete(rc)
	not is_aks_rbac_unknown(rc)
	not has_aks_rbac_enabled(rc)
	violation := {
		"rule_id": "azure-aks-rbac",
		"severity": "HIGH",
		"message": sprintf("Azure Kubernetes Service cluster %s must set role_based_access_control_enabled = true", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["role_based_access_control_enabled"],
			"suggested_value": true,
			"description": "Set role_based_access_control_enabled = true on the azurerm_kubernetes_cluster resource",
		},
	}
}

is_aks_rbac_unknown(rc) if {
	rc.change.after_unknown == true
}

is_aks_rbac_unknown(rc) if {
	rc.change.after_unknown.role_based_access_control_enabled == true
}

has_aks_rbac_enabled(rc) if {
	rc.change.after.role_based_access_control_enabled == true
}
