package engine

import (
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
)

// isDisallowedBuiltin reports whether an OPA built-in should be excluded from
// tf-sim policy compilation and evaluation to prevent outbound network access,
// DNS lookups, runtime/environment inspection, or external I/O.
func isDisallowedBuiltin(name string) bool {
	switch name {
	case "http.send", "net.lookup_ip_addr", "opa.runtime", "internal.print", "print":
		return true
	}
	if strings.HasPrefix(name, "http.") || strings.HasPrefix(name, "net.lookup_") {
		return true
	}
	return false
}

// SafeCapabilities returns an OPA *ast.Capabilities derived from the current
// OPA version with network, DNS lookup, runtime, and print built-ins removed
// and remote JSON schema network fetches disabled (AllowNet set to an empty
// non-nil slice). Pure Rego built-ins (including net.cidr_* helpers) remain
// enabled.
func SafeCapabilities() *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion()
	filtered := make([]*ast.Builtin, 0, len(caps.Builtins))
	for _, b := range caps.Builtins {
		if b == nil || isDisallowedBuiltin(b.Name) {
			continue
		}
		filtered = append(filtered, b)
	}
	caps.Builtins = filtered
	caps.AllowNet = []string{}
	return caps
}
