package config

import "github.com/cavi-ai/secure-agent/internal/policypack"

// ExportPolicyPack exports the team policy bundle from the supplied state dir
// and optional config overlay path.
func ExportPolicyPack(opts policypack.ExportOptions) (policypack.PolicyPack, error) {
	return policypack.ExportFromPaths(opts)
}

// ValidatePolicyPackYAML parses, validates, and verifies the checksum of a
// YAML team policy pack without mutating any local configuration.
func ValidatePolicyPackYAML(data []byte) (policypack.PolicyPack, error) {
	return policypack.ParseYAML(data)
}
