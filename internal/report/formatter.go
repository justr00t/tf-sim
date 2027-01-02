package report

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/justr00t/tf-sim/internal/model"
)

// Standard output format constants.
const (
	FormatTable    = "table"
	FormatJSON     = "json"
	FormatMarkdown = "markdown"
	FormatSARIF    = "sarif"
	FormatJUnit    = "junit"
)

const (
	sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
	sarifToolName  = "tf-sim"
	sarifInfoURI   = "https://github.com/justr00t/tf-sim"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string                     `json:"name"`
	InformationURI string                     `json:"informationUri"`
	Rules          []sarifReportingDescriptor `json:"rules"`
}

type sarifReportingDescriptor struct {
	ID               string        `json:"id"`
	ShortDescription *sarifMessage `json:"shortDescription,omitempty"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

type sarifResult struct {
	RuleID       string             `json:"ruleId"`
	Level        string             `json:"level"`
	Message      sarifMessage       `json:"message"`
	Locations    []sarifLocation    `json:"locations,omitempty"`
	Suppressions []sarifSuppression `json:"suppressions,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// NormalizeFormat validates and canonicalizes the requested output format.
func NormalizeFormat(format string) (string, error) {
	return normalizeFormat(format)
}

// normalizeFormat validates and canonicalizes the requested output format.
func normalizeFormat(format string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(format))
	switch norm {
	case FormatTable, FormatJSON, FormatMarkdown, FormatSARIF, FormatJUnit:
		return norm, nil
	default:
		return "", fmt.Errorf("unsupported output format %q: expected %q, %q, %q, %q, or %q", format, FormatTable, FormatJSON, FormatMarkdown, FormatSARIF, FormatJUnit)
	}
}

func mapSARIFLevel(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL", "HIGH", "ERROR":
		return "error"
	case "MEDIUM", "WARNING":
		return "warning"
	case "LOW", "INFO", "NOTE":
		return "note"
	default:
		return "error"
	}
}

func normalizeSARIFURI(p string) string {
	return strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(p)), "\\", "/")
}

func newSARIFLog(rules []sarifReportingDescriptor, results []sarifResult) (string, error) {
	if rules == nil {
		rules = make([]sarifReportingDescriptor, 0)
	}
	if results == nil {
		results = make([]sarifResult, 0)
	}
	log := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           sarifToolName,
						InformationURI: sarifInfoURI,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshaling SARIF log to JSON: %w", err)
	}
	return string(data), nil
}

// FormatVerificationResult formats a static AST verification result across table, json, markdown, sarif, or junit formats.
func FormatVerificationResult(res *model.VerificationResult, format string) (string, error) {
	if res == nil {
		return "", fmt.Errorf("verification result cannot be nil")
	}
	norm, err := normalizeFormat(format)
	if err != nil {
		return "", err
	}

	switch norm {
	case FormatJSON:
		data, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshaling verification result to JSON: %w", err)
		}
		return string(data), nil

	case FormatSARIF:
		return formatVerificationSARIF(res)

	case FormatJUnit:
		return formatVerificationJUnit(res)

	case FormatTable:
		var b strings.Builder
		status := "VALID"
		if !res.Valid {
			status = "INVALID"
		}
		b.WriteString(fmt.Sprintf("Policy:      %s\n", res.PolicyPath))
		b.WriteString(fmt.Sprintf("Package:     %s\n", res.PackageName))
		b.WriteString(fmt.Sprintf("Status:      %s\n", status))
		b.WriteString(fmt.Sprintf("Diagnostics: %d\n", len(res.Diagnostics)))

		if len(res.Diagnostics) > 0 {
			b.WriteString("\n")
			w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "SEVERITY\tLINE\tRESOURCE TYPE\tINVALID PATH\tMESSAGE")
			for _, d := range res.Diagnostics {
				fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", d.Severity, d.Line, d.ResourceType, d.InvalidPath, d.Message)
			}
			w.Flush()
		}
		return b.String(), nil

	case FormatMarkdown:
		var b strings.Builder
		statusBadge := "✅ VALID"
		if !res.Valid {
			statusBadge = "❌ INVALID"
		}
		b.WriteString(fmt.Sprintf("# Policy Verification: %s\n\n", res.PolicyPath))
		b.WriteString(fmt.Sprintf("- **Status:** %s\n", statusBadge))
		b.WriteString(fmt.Sprintf("- **Package:** `%s`\n", res.PackageName))
		b.WriteString(fmt.Sprintf("- **Total Diagnostics:** %d\n\n", len(res.Diagnostics)))

		if len(res.Diagnostics) == 0 {
			b.WriteString("No schema diagnostics detected. Policy is valid.\n")
		} else {
			b.WriteString("### Diagnostics\n\n")
			b.WriteString("| Severity | Line | Resource Type | Invalid Path | Message |\n")
			b.WriteString("| --- | --- | --- | --- | --- |\n")
			for _, d := range res.Diagnostics {
				b.WriteString(fmt.Sprintf("| %s | %d | `%s` | `%s` | %s |\n", d.Severity, d.Line, d.ResourceType, d.InvalidPath, d.Message))
			}
		}
		return b.String(), nil

	default:
		return "", fmt.Errorf("unsupported output format %q: expected %q, %q, %q, %q, or %q", format, FormatTable, FormatJSON, FormatMarkdown, FormatSARIF, FormatJUnit)
	}
}

func formatVerificationSARIF(res *model.VerificationResult) (string, error) {
	rules := make([]sarifReportingDescriptor, 0)
	seenRules := make(map[string]bool)
	results := make([]sarifResult, 0, len(res.Diagnostics))

	for _, d := range res.Diagnostics {
		var ruleID, desc string
		switch {
		case strings.HasPrefix(d.ResourceType, "fixture:"):
			ruleID = "TFSIM-VERIFY-FIXTURE"
			desc = "Policy test fixture assertion failure"
		case d.ResourceType == "data":
			ruleID = "TFSIM-VERIFY-DATA"
			desc = "External OPA data document reference validation error"
		case d.ResourceType == "":
			ruleID = "TFSIM-VERIFY-AST"
			desc = "Rego AST syntax, compilation, or entrypoint error"
		default:
			ruleID = "TFSIM-VERIFY-SCHEMA"
			desc = "Provider schema attribute or resource type validation error"
		}

		if !seenRules[ruleID] {
			seenRules[ruleID] = true
			rules = append(rules, sarifReportingDescriptor{
				ID:               ruleID,
				ShortDescription: &sarifMessage{Text: desc},
			})
		}

		uri := normalizeSARIFURI(d.PolicyFile)
		if uri == "" {
			uri = normalizeSARIFURI(res.PolicyPath)
		}
		if uri == "" {
			uri = "policy.rego"
		}

		line := max(d.Line, 1)

		loc := sarifLocation{
			PhysicalLocation: &sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
				Region:           &sarifRegion{StartLine: line},
			},
		}

		if d.ResourceType != "" || d.InvalidPath != "" {
			fqn := d.ResourceType
			if d.InvalidPath != "" {
				if fqn != "" {
					fqn = fqn + "." + d.InvalidPath
				} else {
					fqn = d.InvalidPath
				}
			}
			loc.LogicalLocations = []sarifLogicalLocation{
				{
					Name:               d.InvalidPath,
					FullyQualifiedName: fqn,
					Kind:               d.ResourceType,
				},
			}
		}

		results = append(results, sarifResult{
			RuleID:    ruleID,
			Level:     mapSARIFLevel(d.Severity),
			Message:   sarifMessage{Text: d.Message},
			Locations: []sarifLocation{loc},
		})
	}

	return newSARIFLog(rules, results)
}

// FormatEvalResult formats a single plan evaluation result across table, json, markdown, sarif, or junit formats.
func FormatEvalResult(res *model.EvalResult, format string) (string, error) {
	if res == nil {
		return "", fmt.Errorf("eval result cannot be nil")
	}
	norm, err := normalizeFormat(format)
	if err != nil {
		return "", err
	}

	switch norm {
	case FormatJSON:
		data, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshaling eval result to JSON: %w", err)
		}
		return string(data), nil

	case FormatSARIF:
		return formatEvalSARIF(res)

	case FormatJUnit:
		return formatEvalJUnit(res)

	case FormatTable:
		var b strings.Builder
		status := "PASSED"
		if !res.Passed {
			status = "BLOCKED"
		}
		b.WriteString(fmt.Sprintf("Repository:      %s\n", res.RepoName))
		b.WriteString(fmt.Sprintf("Snapshot ID:     %s\n", res.SnapshotID))
		b.WriteString(fmt.Sprintf("Total Resources: %d\n", res.TotalResources))
		b.WriteString(fmt.Sprintf("Status:          %s\n", status))
		if res.FailOnSeverity != "" && res.FailOnSeverity != model.SeverityLow {
			b.WriteString(fmt.Sprintf("Fail-On:         %s\n", res.FailOnSeverity))
		}
		if res.FailOnWarn {
			b.WriteString("Fail-On-Warn:    enabled\n")
		}
		b.WriteString(fmt.Sprintf("Violations:      %d\n", len(res.Violations)))
		if len(res.Warnings) > 0 {
			b.WriteString(fmt.Sprintf("Warnings:        %d\n", len(res.Warnings)))
		}
		if len(res.WaivedViolations) > 0 {
			b.WriteString(fmt.Sprintf("Waived:          %d\n", len(res.WaivedViolations)))
		}
		if len(res.WaivedWarnings) > 0 {
			b.WriteString(fmt.Sprintf("Waived Warnings: %d\n", len(res.WaivedWarnings)))
		}

		if len(res.Violations) > 0 {
			b.WriteString("\n")
			writeViolationsTextTable(&b, res.Violations, "")
		}

		if len(res.Warnings) > 0 {
			b.WriteString("\nWarnings:\n")
			writeViolationsTextTable(&b, res.Warnings, "")
		}

		if len(res.WaivedViolations) > 0 {
			b.WriteString("\nWaived Violations:\n")
			writeWaivedViolationsTextTable(&b, res.WaivedViolations, "")
		}

		if len(res.WaivedWarnings) > 0 {
			b.WriteString("\nWaived Warnings:\n")
			writeWaivedViolationsTextTable(&b, res.WaivedWarnings, "")
		}
		return b.String(), nil

	case FormatMarkdown:
		var b strings.Builder
		statusBadge := "✅ PASSED"
		if !res.Passed {
			statusBadge = "❌ BLOCKED"
		}
		b.WriteString(fmt.Sprintf("# Evaluation Result: %s\n\n", res.RepoName))
		b.WriteString(fmt.Sprintf("- **Snapshot ID:** `%s`\n", res.SnapshotID))
		b.WriteString(fmt.Sprintf("- **Status:** %s\n", statusBadge))
		if res.FailOnSeverity != "" && res.FailOnSeverity != model.SeverityLow {
			b.WriteString(fmt.Sprintf("- **Fail-On Severity:** `%s`\n", res.FailOnSeverity))
		}
		if res.FailOnWarn {
			b.WriteString("- **Fail-On Warn:** `enabled`\n")
		}
		b.WriteString(fmt.Sprintf("- **Total Resources:** %d\n", res.TotalResources))
		b.WriteString(fmt.Sprintf("- **Total Violations:** %d\n", len(res.Violations)))
		if len(res.Warnings) > 0 {
			b.WriteString(fmt.Sprintf("- **Total Warnings:** %d\n", len(res.Warnings)))
		}
		if len(res.WaivedViolations) > 0 {
			b.WriteString(fmt.Sprintf("- **Waived Violations:** %d\n", len(res.WaivedViolations)))
		}
		if len(res.WaivedWarnings) > 0 {
			b.WriteString(fmt.Sprintf("- **Waived Warnings:** %d\n", len(res.WaivedWarnings)))
		}
		b.WriteString("\n")

		if len(res.Violations) == 0 {
			switch {
			case !res.Passed && len(res.Warnings) > 0:
				b.WriteString("No blocking policy violations found, but evaluation failed due to warnings (`--fail-on-warn`).\n")
			case len(res.Warnings) > 0:
				b.WriteString("No blocking policy violations found. Plan passed evaluation with advisory warnings.\n")
			case len(res.WaivedViolations) > 0 || len(res.WaivedWarnings) > 0:
				b.WriteString("No unwaived policy violations found. Plan passed evaluation.\n")
			default:
				b.WriteString("No policy violations found. Plan passed evaluation.\n")
			}
		} else {
			b.WriteString("### Violations\n\n")
			writeEvalFindingsMarkdownTable(&b, res.Violations)
		}

		if len(res.Warnings) > 0 {
			b.WriteString("\n### Warnings\n\n")
			writeEvalFindingsMarkdownTable(&b, res.Warnings)
		}

		if len(res.WaivedViolations) > 0 {
			b.WriteString("\n### Waived Violations\n\n")
			writeWaivedViolationsMarkdownTable(&b, res.WaivedViolations)
		}

		if len(res.WaivedWarnings) > 0 {
			b.WriteString("\n### Waived Warnings\n\n")
			writeWaivedViolationsMarkdownTable(&b, res.WaivedWarnings)
		}
		return b.String(), nil

	default:
		return "", fmt.Errorf("unsupported output format %q: expected %q, %q, %q, %q, or %q", format, FormatTable, FormatJSON, FormatMarkdown, FormatSARIF, FormatJUnit)
	}
}

func formatEvalSARIF(res *model.EvalResult) (string, error) {
	rules := make([]sarifReportingDescriptor, 0)
	seenRules := make(map[string]bool)
	results := make([]sarifResult, 0, len(res.Violations)+len(res.Warnings)+len(res.WaivedViolations)+len(res.WaivedWarnings))

	uri := normalizeSARIFURI(res.RepoName)
	if uri == "" {
		uri = normalizeSARIFURI(res.SnapshotID)
	}
	if uri == "" {
		uri = "plan.json"
	}

	for _, v := range res.Violations {
		results = append(results, buildPolicyViolationSARIFResult(uri, v, false, false, true, &rules, seenRules))
	}
	for _, w := range res.Warnings {
		results = append(results, buildPolicyViolationSARIFResult(uri, w, true, false, true, &rules, seenRules))
	}
	for _, v := range res.WaivedViolations {
		results = append(results, buildPolicyViolationSARIFResult(uri, v, false, true, true, &rules, seenRules))
	}
	for _, w := range res.WaivedWarnings {
		results = append(results, buildPolicyViolationSARIFResult(uri, w, true, true, true, &rules, seenRules))
	}

	return newSARIFLog(rules, results)
}

// FormatBlastRadiusReport formats a cross-repo blast-radius backtest report across table, json, markdown, sarif, or junit formats.
func FormatBlastRadiusReport(rep *model.BlastRadiusReport, format string) (string, error) {
	if rep == nil {
		return "", fmt.Errorf("blast radius report cannot be nil")
	}
	norm, err := normalizeFormat(format)
	if err != nil {
		return "", err
	}

	switch norm {
	case FormatJSON:
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshaling blast radius report to JSON: %w", err)
		}
		return string(data), nil

	case FormatSARIF:
		return formatBlastRadiusSARIF(rep)

	case FormatJUnit:
		return formatBlastRadiusJUnit(rep)

	case FormatTable:
		var b strings.Builder
		b.WriteString("============================================================\n")
		b.WriteString("               BLAST-RADIUS SIMULATION REPORT               \n")
		b.WriteString("============================================================\n")
		b.WriteString(fmt.Sprintf("Policy:             %s\n", rep.PolicyPath))
		if rep.FailOnSeverity != "" && rep.FailOnSeverity != model.SeverityLow {
			b.WriteString(fmt.Sprintf("Fail-On Severity:   %s\n", rep.FailOnSeverity))
		}
		if rep.FailOnWarn {
			b.WriteString("Fail-On-Warn:       enabled\n")
		}
		b.WriteString(fmt.Sprintf("Repos Analyzed:     %d (Impacted: %d)\n", rep.TotalReposAnalyzed, rep.ImpactedReposCount))
		b.WriteString(fmt.Sprintf("Plans Analyzed:     %d (Blocked: %d)\n", rep.TotalPlansAnalyzed, rep.BlockedPlansCount))
		if rep.WarnedPlansCount > 0 {
			b.WriteString(fmt.Sprintf("Warned Plans:       %d\n", rep.WarnedPlansCount))
		}
		b.WriteString(fmt.Sprintf("Total Resources:    %d\n", rep.TotalResources))
		b.WriteString(fmt.Sprintf("Total Violations:   %d\n", rep.TotalViolations))
		if rep.TotalWarnings > 0 {
			b.WriteString(fmt.Sprintf("Total Warnings:     %d\n", rep.TotalWarnings))
		}
		if rep.WaivedViolationsCount > 0 {
			b.WriteString(fmt.Sprintf("Waived Violations:  %d\n", rep.WaivedViolationsCount))
		}
		if rep.WaivedWarningsCount > 0 {
			b.WriteString(fmt.Sprintf("Waived Warnings:    %d\n", rep.WaivedWarningsCount))
		}
		b.WriteString("\n")

		// Deterministic provider breakdown
		providerKeys := sortedProviderKeys(rep.BreakdownByProvider)

		b.WriteString("--- Breakdown by Cloud Provider ---\n")
		if len(providerKeys) == 0 {
			b.WriteString("No provider violations.\n\n")
		} else {
			w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "PROVIDER\tVIOLATIONS")
			for _, prov := range providerKeys {
				fmt.Fprintf(w, "%s\t%d\n", prov, rep.BreakdownByProvider[prov])
			}
			w.Flush()
			b.WriteString("\n")
		}

		showWarnings := rep.TotalWarnings > 0 || hasRepoWarnings(rep)

		b.WriteString("--- Repository Impact Summary ---\n")
		if len(rep.RepoImpacts) == 0 {
			b.WriteString("No repositories evaluated.\n")
		} else {
			w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
			if showWarnings {
				fmt.Fprintln(w, "REPOSITORY\tPLANS TESTED\tBLOCKED PLANS\tVIOLATIONS\tWARNINGS\tSTATUS")
			} else {
				fmt.Fprintln(w, "REPOSITORY\tPLANS TESTED\tBLOCKED PLANS\tVIOLATIONS\tSTATUS")
			}
			for _, imp := range rep.RepoImpacts {
				status := "PASSED"
				if imp.BlockedPlansCount > 0 {
					status = "IMPACTED"
				}
				if showWarnings {
					fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%s\n",
						imp.RepoName, imp.TotalPlansTested, imp.BlockedPlansCount, len(imp.Violations), len(imp.Warnings), status)
				} else {
					fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%s\n",
						imp.RepoName, imp.TotalPlansTested, imp.BlockedPlansCount, len(imp.Violations), status)
				}
			}
			w.Flush()
		}

		if rep.TotalViolations > 0 {
			b.WriteString("\n--- Detailed Violations by Repository ---\n")
			for _, imp := range rep.RepoImpacts {
				if len(imp.Violations) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("\nRepository: %s (%d violations)\n", imp.RepoName, len(imp.Violations)))
				writeViolationsTextTable(&b, imp.Violations, "  ")
			}
		}

		if showWarnings {
			b.WriteString("\n--- Detailed Warnings by Repository ---\n")
			for _, imp := range rep.RepoImpacts {
				if len(imp.Warnings) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("\nRepository: %s (%d warnings)\n", imp.RepoName, len(imp.Warnings)))
				writeViolationsTextTable(&b, imp.Warnings, "  ")
			}
		}

		if rep.WaivedViolationsCount > 0 || hasWaivedRepoViolations(rep) {
			b.WriteString("\n--- Waived Violations by Repository ---\n")
			for _, imp := range rep.RepoImpacts {
				if len(imp.WaivedViolations) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("\nRepository: %s (%d waived)\n", imp.RepoName, len(imp.WaivedViolations)))
				writeWaivedViolationsTextTable(&b, imp.WaivedViolations, "  ")
			}
		}

		if rep.WaivedWarningsCount > 0 || hasWaivedRepoWarnings(rep) {
			b.WriteString("\n--- Waived Warnings by Repository ---\n")
			for _, imp := range rep.RepoImpacts {
				if len(imp.WaivedWarnings) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("\nRepository: %s (%d waived warnings)\n", imp.RepoName, len(imp.WaivedWarnings)))
				writeWaivedViolationsTextTable(&b, imp.WaivedWarnings, "  ")
			}
		}

		return b.String(), nil

	case FormatMarkdown:
		var b strings.Builder
		b.WriteString("# Blast-Radius Simulation Report\n\n")
		b.WriteString(fmt.Sprintf("**Policy:** `%s`\n\n", rep.PolicyPath))

		b.WriteString("## Executive Summary\n\n")
		b.WriteString("| Metric | Value |\n")
		b.WriteString("| --- | --- |\n")
		b.WriteString(fmt.Sprintf("| Total Repositories Analyzed | %d |\n", rep.TotalReposAnalyzed))
		b.WriteString(fmt.Sprintf("| Impacted Repositories | %d |\n", rep.ImpactedReposCount))
		b.WriteString(fmt.Sprintf("| Total Plans Analyzed | %d |\n", rep.TotalPlansAnalyzed))
		b.WriteString(fmt.Sprintf("| Blocked Plans | %d |\n", rep.BlockedPlansCount))
		if rep.WarnedPlansCount > 0 {
			b.WriteString(fmt.Sprintf("| Warned Plans | %d |\n", rep.WarnedPlansCount))
		}
		b.WriteString(fmt.Sprintf("| Total Resources Evaluated | %d |\n", rep.TotalResources))
		b.WriteString(fmt.Sprintf("| Total Policy Violations | %d |\n", rep.TotalViolations))
		if rep.TotalWarnings > 0 {
			b.WriteString(fmt.Sprintf("| Total Policy Warnings | %d |\n", rep.TotalWarnings))
		}
		if rep.FailOnSeverity != "" && rep.FailOnSeverity != model.SeverityLow {
			b.WriteString(fmt.Sprintf("| Fail-On Severity | `%s` |\n", rep.FailOnSeverity))
		}
		if rep.FailOnWarn {
			b.WriteString("| Fail-On Warn | `enabled` |\n")
		}
		if rep.WaivedViolationsCount > 0 {
			b.WriteString(fmt.Sprintf("| Waived Policy Violations | %d |\n", rep.WaivedViolationsCount))
		}
		if rep.WaivedWarningsCount > 0 {
			b.WriteString(fmt.Sprintf("| Waived Policy Warnings | %d |\n", rep.WaivedWarningsCount))
		}
		b.WriteString("\n")

		// Deterministic provider breakdown
		providerKeys := sortedProviderKeys(rep.BreakdownByProvider)

		b.WriteString("## Breakdown by Cloud Provider\n\n")
		if len(providerKeys) == 0 {
			b.WriteString("No provider violations detected.\n\n")
		} else {
			b.WriteString("| Cloud Provider | Violations |\n")
			b.WriteString("| --- | --- |\n")
			for _, prov := range providerKeys {
				b.WriteString(fmt.Sprintf("| `%s` | %d |\n", prov, rep.BreakdownByProvider[prov]))
			}
			b.WriteString("\n")
		}

		showWarnings := rep.TotalWarnings > 0 || hasRepoWarnings(rep)

		b.WriteString("## Repository Impact\n\n")
		if len(rep.RepoImpacts) == 0 {
			b.WriteString("No repositories evaluated.\n\n")
		} else {
			if showWarnings {
				b.WriteString("| Repository | Plans Tested | Blocked Plans | Violations | Warnings | Status |\n")
				b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
			} else {
				b.WriteString("| Repository | Plans Tested | Blocked Plans | Violations | Status |\n")
				b.WriteString("| --- | --- | --- | --- | --- |\n")
			}
			for _, imp := range rep.RepoImpacts {
				statusBadge := "✅ PASSED"
				if imp.BlockedPlansCount > 0 {
					statusBadge = "❌ IMPACTED"
				}
				if showWarnings {
					b.WriteString(fmt.Sprintf("| `%s` | %d | %d | %d | %d | %s |\n",
						imp.RepoName, imp.TotalPlansTested, imp.BlockedPlansCount, len(imp.Violations), len(imp.Warnings), statusBadge))
				} else {
					b.WriteString(fmt.Sprintf("| `%s` | %d | %d | %d | %s |\n",
						imp.RepoName, imp.TotalPlansTested, imp.BlockedPlansCount, len(imp.Violations), statusBadge))
				}
			}
			b.WriteString("\n")
		}

		// Collapsible <details> blocks for each impacted repo
		hasImpacted := false
		for _, imp := range rep.RepoImpacts {
			if len(imp.Violations) > 0 {
				hasImpacted = true
				break
			}
		}

		if hasImpacted {
			b.WriteString("## Impact Details\n\n")
			for _, imp := range rep.RepoImpacts {
				if len(imp.Violations) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("<details>\n<summary><b>%s</b> — %d violation(s)</summary>\n\n", imp.RepoName, len(imp.Violations)))
				writeBacktestFindingsMarkdownTable(&b, imp.Violations)
				b.WriteString("\n</details>\n\n")
			}
		}

		if showWarnings {
			b.WriteString("## Advisory Warnings\n\n")
			for _, imp := range rep.RepoImpacts {
				if len(imp.Warnings) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("<details>\n<summary><b>%s</b> — %d warning(s)</summary>\n\n", imp.RepoName, len(imp.Warnings)))
				writeBacktestFindingsMarkdownTable(&b, imp.Warnings)
				b.WriteString("\n</details>\n\n")
			}
		}

		if rep.WaivedViolationsCount > 0 || hasWaivedRepoViolations(rep) {
			b.WriteString("## Waived Violations\n\n")
			for _, imp := range rep.RepoImpacts {
				if len(imp.WaivedViolations) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("<details>\n<summary><b>%s</b> — %d waived violation(s)</summary>\n\n", escapeMarkdownTableCell(imp.RepoName), len(imp.WaivedViolations)))
				writeWaivedViolationsMarkdownTable(&b, imp.WaivedViolations)
				b.WriteString("\n</details>\n\n")
			}
		}

		if rep.WaivedWarningsCount > 0 || hasWaivedRepoWarnings(rep) {
			b.WriteString("## Waived Warnings\n\n")
			for _, imp := range rep.RepoImpacts {
				if len(imp.WaivedWarnings) == 0 {
					continue
				}
				b.WriteString(fmt.Sprintf("<details>\n<summary><b>%s</b> — %d waived warning(s)</summary>\n\n", escapeMarkdownTableCell(imp.RepoName), len(imp.WaivedWarnings)))
				writeWaivedViolationsMarkdownTable(&b, imp.WaivedWarnings)
				b.WriteString("\n</details>\n\n")
			}
		}

		return b.String(), nil

	default:
		return "", fmt.Errorf("unsupported output format %q: expected %q, %q, %q, %q, or %q", format, FormatTable, FormatJSON, FormatMarkdown, FormatSARIF, FormatJUnit)
	}
}

func formatBlastRadiusSARIF(rep *model.BlastRadiusReport) (string, error) {
	rules := make([]sarifReportingDescriptor, 0)
	seenRules := make(map[string]bool)
	results := make([]sarifResult, 0, rep.TotalViolations+rep.TotalWarnings+rep.WaivedViolationsCount+rep.WaivedWarningsCount)

	for _, imp := range rep.RepoImpacts {
		uri := normalizeSARIFURI(imp.RepoName)
		if uri == "" {
			uri = "plan.json"
		}
		for _, v := range imp.Violations {
			results = append(results, buildPolicyViolationSARIFResult(uri, v, false, false, false, &rules, seenRules))
		}
		for _, w := range imp.Warnings {
			results = append(results, buildPolicyViolationSARIFResult(uri, w, true, false, false, &rules, seenRules))
		}
		for _, v := range imp.WaivedViolations {
			results = append(results, buildPolicyViolationSARIFResult(uri, v, false, true, false, &rules, seenRules))
		}
		for _, w := range imp.WaivedWarnings {
			results = append(results, buildPolicyViolationSARIFResult(uri, w, true, true, false, &rules, seenRules))
		}
	}

	return newSARIFLog(rules, results)
}

func buildPolicyViolationSARIFResult(
	uri string,
	v model.PolicyViolation,
	isWarning bool,
	waived bool,
	includeRemediation bool,
	rules *[]sarifReportingDescriptor,
	seenRules map[string]bool,
) sarifResult {
	ruleID := strings.TrimSpace(v.RuleID)
	if ruleID == "" {
		ruleID = "TFSIM-POLICY"
	}
	if !seenRules[ruleID] {
		seenRules[ruleID] = true
		*rules = append(*rules, sarifReportingDescriptor{
			ID:               ruleID,
			ShortDescription: &sarifMessage{Text: v.Message},
		})
	}

	msgText := v.Message
	if !waived {
		msgText = formatViolationDisplayMessage(v)
	}
	if includeRemediation && v.Remediation != nil && strings.TrimSpace(v.Remediation.Description) != "" {
		msgText = fmt.Sprintf("%s (Remediation: %s)", msgText, v.Remediation.Description)
	}

	loc := sarifLocation{
		PhysicalLocation: &sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: uri},
			Region:           &sarifRegion{StartLine: 1},
		},
	}
	if v.ResourceAddress != "" || v.ResourceType != "" || v.ResourceName != "" {
		loc.LogicalLocations = []sarifLogicalLocation{
			{
				Name:               v.ResourceName,
				FullyQualifiedName: v.ResourceAddress,
				Kind:               v.ResourceType,
			},
		}
	}

	var suppressions []sarifSuppression
	if waived {
		suppressions = buildSARIFWaiverSuppression(v.Waiver)
	}

	levelSeverity := v.Severity
	if isWarning {
		levelSeverity = "WARNING"
	}

	return sarifResult{
		RuleID:       ruleID,
		Level:        mapSARIFLevel(levelSeverity),
		Message:      sarifMessage{Text: msgText},
		Locations:    []sarifLocation{loc},
		Suppressions: suppressions,
	}
}

func expiredWaiverNote(w *model.WaiverInfo) string {
	if w == nil {
		return "Expired waiver"
	}
	if note := strings.TrimSpace(w.Note); note != "" {
		return note
	}
	expires := strings.TrimSpace(w.Expires)
	reason := strings.TrimSpace(w.Reason)
	switch {
	case expires != "" && reason != "":
		return fmt.Sprintf("Expired waiver (expired %s): %s", expires, reason)
	case expires != "":
		return fmt.Sprintf("Expired waiver (expired %s)", expires)
	case reason != "":
		return fmt.Sprintf("Expired waiver: %s", reason)
	default:
		return "Expired waiver"
	}
}

func formatViolationDisplayMessage(v model.PolicyViolation) string {
	if v.Waiver != nil && v.Waiver.Status == model.WaiverStatusExpired {
		return fmt.Sprintf("%s [%s]", v.Message, expiredWaiverNote(v.Waiver))
	}
	return v.Message
}

func waiverExpiresAndReason(w *model.WaiverInfo) (string, string) {
	expires := "never"
	reason := "-"
	if w != nil {
		if e := strings.TrimSpace(w.Expires); e != "" {
			expires = e
		}
		if r := strings.TrimSpace(w.Reason); r != "" {
			reason = r
		}
	}
	return expires, reason
}

func hasWaivedRepoViolations(rep *model.BlastRadiusReport) bool {
	if rep == nil {
		return false
	}
	for _, imp := range rep.RepoImpacts {
		if len(imp.WaivedViolations) > 0 {
			return true
		}
	}
	return false
}

func hasRepoWarnings(rep *model.BlastRadiusReport) bool {
	if rep == nil {
		return false
	}
	for _, imp := range rep.RepoImpacts {
		if len(imp.Warnings) > 0 {
			return true
		}
	}
	return false
}

func hasWaivedRepoWarnings(rep *model.BlastRadiusReport) bool {
	if rep == nil {
		return false
	}
	for _, imp := range rep.RepoImpacts {
		if len(imp.WaivedWarnings) > 0 {
			return true
		}
	}
	return false
}

func writeEvalFindingsMarkdownTable(b *strings.Builder, findings []model.PolicyViolation) {
	b.WriteString("| Rule ID | Severity | Resource Address | Message | Remediation |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, v := range findings {
		remDesc := "None"
		if v.Remediation != nil && v.Remediation.Description != "" {
			remDesc = v.Remediation.Description
		}
		addr := fmt.Sprintf("`%s`", v.ResourceAddress)
		msg := formatViolationDisplayMessage(v)
		if v.Waiver != nil {
			addr = escapeMarkdownTableCell(v.ResourceAddress)
			msg = escapeMarkdownTableCell(msg)
			remDesc = escapeMarkdownTableCell(remDesc)
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s |\n", v.RuleID, v.Severity, addr, msg, remDesc))
	}
}

func writeBacktestFindingsMarkdownTable(b *strings.Builder, findings []model.PolicyViolation) {
	b.WriteString("| Rule ID | Severity | Resource Address | Message |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, v := range findings {
		addr := fmt.Sprintf("`%s`", v.ResourceAddress)
		msg := formatViolationDisplayMessage(v)
		if v.Waiver != nil {
			addr = escapeMarkdownTableCell(v.ResourceAddress)
			msg = escapeMarkdownTableCell(msg)
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n", v.RuleID, v.Severity, addr, msg))
	}
}

func buildSARIFWaiverSuppression(w *model.WaiverInfo) []sarifSuppression {
	justification := "Waived by policy exception"
	if w != nil {
		reason := strings.TrimSpace(w.Reason)
		expires := strings.TrimSpace(w.Expires)
		switch {
		case reason != "" && expires != "":
			justification = fmt.Sprintf("%s (expires %s)", reason, expires)
		case reason != "":
			justification = reason
		case expires != "":
			justification = fmt.Sprintf("Waived by policy exception (expires %s)", expires)
		}
	}
	return []sarifSuppression{
		{
			Kind:          "external",
			Status:        "accepted",
			Justification: justification,
		},
	}
}

// FormatRemediationPatches formats a slice of remediation patches across table, json, markdown, sarif, or junit formats.
func FormatRemediationPatches(patches []model.RemediationPatch, format string) (string, error) {
	norm, err := normalizeFormat(format)
	if err != nil {
		return "", err
	}

	if norm == FormatSARIF {
		return formatRemediationSARIF(patches)
	}
	if norm == FormatJUnit {
		return formatRemediationPatchesJUnit(patches)
	}

	if len(patches) == 0 {
		if norm == FormatJSON {
			return "[]", nil
		}
		return "No remediation patches generated.", nil
	}

	switch norm {
	case FormatJSON:
		data, err := json.MarshalIndent(patches, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshaling remediation patches to JSON: %w", err)
		}
		return string(data), nil

	case FormatTable:
		var b strings.Builder
		appendRemediationPatchesTable(&b, patches)
		return b.String(), nil

	case FormatMarkdown:
		var b strings.Builder
		appendRemediationPatchesMarkdown(&b, patches)
		return b.String(), nil

	default:
		return "", fmt.Errorf("unsupported output format %q: expected %q, %q, %q, %q, or %q", format, FormatTable, FormatJSON, FormatMarkdown, FormatSARIF, FormatJUnit)
	}
}

// FormatRemediationReport formats a full RemediationReport (patches, skipped diagnostics, and summary) across table, json, markdown, sarif, or junit formats.
func FormatRemediationReport(rep *model.RemediationReport, format string) (string, error) {
	norm, err := normalizeFormat(format)
	if err != nil {
		return "", err
	}

	outRep := normalizeRemediationReport(rep)

	switch norm {
	case FormatJSON:
		data, err := json.MarshalIndent(outRep, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshaling remediation report to JSON: %w", err)
		}
		return string(data), nil

	case FormatSARIF:
		return formatRemediationReportSARIF(&outRep)

	case FormatJUnit:
		return formatRemediationReportJUnit(&outRep)

	case FormatTable:
		if len(outRep.Patches) == 0 && len(outRep.Skipped) == 0 {
			return "No remediation patches generated.", nil
		}
		var b strings.Builder
		if len(outRep.Patches) > 0 {
			appendRemediationPatchesTable(&b, outRep.Patches)
		} else {
			b.WriteString(fmt.Sprintf("No automated remediation patches generated (%d violation(s) require manual review).\n", len(outRep.Skipped)))
		}
		if len(outRep.Skipped) > 0 {
			b.WriteString(fmt.Sprintf("\nSkipped / Manual-Review Violations: %d\n\n", len(outRep.Skipped)))
			w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "RESOURCE ADDRESS\tRULE ID\tREASON\tDETAIL\tGUIDANCE")
			for _, d := range outRep.Skipped {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
					normalizeTableCell(d.ResourceAddress),
					normalizeTableCell(d.RuleID),
					normalizeTableCell(string(d.Reason)),
					normalizeTableCell(d.Detail),
					normalizeTableCell(d.Guidance),
				)
			}
			w.Flush()
		}
		return b.String(), nil

	case FormatMarkdown:
		if len(outRep.Patches) == 0 && len(outRep.Skipped) == 0 {
			return "No remediation patches generated.", nil
		}
		var b strings.Builder
		if len(outRep.Patches) > 0 {
			appendRemediationPatchesMarkdown(&b, outRep.Patches)
		} else {
			b.WriteString(fmt.Sprintf("# Remediation Patches (0)\n\nNo automated remediation patches generated (**%d** violation(s) require manual review).\n\n", len(outRep.Skipped)))
		}
		if len(outRep.Skipped) > 0 {
			b.WriteString(fmt.Sprintf("## Skipped / Manual-Review Violations (%d)\n\n", len(outRep.Skipped)))
			b.WriteString("| Resource | Rule | Severity | Reason | Detail | Guidance |\n")
			b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
			for _, d := range outRep.Skipped {
				b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n",
					escapeMarkdownTableCell(d.ResourceAddress),
					escapeMarkdownTableCell(d.RuleID),
					escapeMarkdownTableCell(d.Severity),
					escapeMarkdownTableCell(string(d.Reason)),
					escapeMarkdownTableCell(d.Detail),
					escapeMarkdownTableCell(d.Guidance),
				))
			}
		}
		return b.String(), nil

	default:
		return "", fmt.Errorf("unsupported output format %q: expected %q, %q, %q, %q, or %q", format, FormatTable, FormatJSON, FormatMarkdown, FormatSARIF, FormatJUnit)
	}
}

func normalizeRemediationReport(rep *model.RemediationReport) model.RemediationReport {
	out := model.RemediationReport{
		Patches: make([]model.RemediationPatch, 0),
		Skipped: make([]model.RemediationDiagnostic, 0),
		Summary: model.RemediationSummary{
			ByReason: make(map[string]int),
		},
	}
	if rep == nil {
		return out
	}
	out.Summary.TotalViolations = rep.Summary.TotalViolations
	out.Summary.PatchedCount = rep.Summary.PatchedCount
	out.Summary.SkippedCount = rep.Summary.SkippedCount
	if rep.Patches != nil {
		out.Patches = rep.Patches
	}
	if rep.Skipped != nil {
		out.Skipped = rep.Skipped
	}
	if rep.Summary.ByReason != nil {
		out.Summary.ByReason = rep.Summary.ByReason
	}
	return out
}

func appendRemediationPatchesTable(b *strings.Builder, patches []model.RemediationPatch) {
	b.WriteString(fmt.Sprintf("Remediation Patches: %d\n\n", len(patches)))
	w := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FILE\tRESOURCE ADDRESS\tDIFF LINES")
	for _, p := range patches {
		diffLines := 0
		trimmed := strings.TrimSpace(p.UnifiedDiff)
		if trimmed != "" {
			diffLines = len(strings.Split(trimmed, "\n"))
		}
		fmt.Fprintf(w, "%s\t%s\t%d\n", p.FilePath, p.ResourceAddress, diffLines)
	}
	w.Flush()
}

func appendRemediationPatchesMarkdown(b *strings.Builder, patches []model.RemediationPatch) {
	b.WriteString(fmt.Sprintf("# Remediation Patches (%d)\n\n", len(patches)))
	for i, p := range patches {
		fence := markdownBacktickFence(p.UnifiedDiff)
		b.WriteString(fmt.Sprintf("### Patch %d: `%s`\n\n", i+1, p.ResourceAddress))
		b.WriteString(fmt.Sprintf("- **File:** `%s`\n\n", p.FilePath))
		b.WriteString(fence + "diff\n")
		b.WriteString(p.UnifiedDiff)
		if !strings.HasSuffix(p.UnifiedDiff, "\n") {
			b.WriteString("\n")
		}
		b.WriteString(fence + "\n\n")
	}
}

func markdownBacktickFence(content string) string {
	maxRun := 0
	curRun := 0
	for i := 0; i < len(content); i++ {
		if content[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	fenceLen := 3
	if maxRun >= fenceLen {
		fenceLen = maxRun + 1
	}
	return strings.Repeat("`", fenceLen)
}

var tableCellReplacer = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ")

func normalizeTableCell(s string) string {
	return strings.TrimSpace(tableCellReplacer.Replace(s))
}

var markdownTableCellReplacer = strings.NewReplacer(
	"\r\n", " ",
	"\r", " ",
	"\n", " ",
	"\t", " ",
	"\\", `\\`,
	"|", `\|`,
	"`", "\\`",
	"[", `\[`,
	"]", `\]`,
	"<", "&lt;",
	">", "&gt;",
)

func escapeMarkdownTableCell(s string) string {
	return strings.TrimSpace(markdownTableCellReplacer.Replace(s))
}

func writeViolationsTextTable(b *strings.Builder, violations []model.PolicyViolation, indent string) {
	w := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "%sRULE ID\tSEVERITY\tRESOURCE ADDRESS\tMESSAGE\n", indent)
	for _, v := range violations {
		fmt.Fprintf(w, "%s%s\t%s\t%s\t%s\n",
			indent,
			normalizeTableCell(v.RuleID),
			normalizeTableCell(v.Severity),
			normalizeTableCell(v.ResourceAddress),
			normalizeTableCell(formatViolationDisplayMessage(v)),
		)
	}
	w.Flush()
}

func writeWaivedViolationsTextTable(b *strings.Builder, violations []model.PolicyViolation, indent string) {
	w := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "%sRULE ID\tSEVERITY\tRESOURCE ADDRESS\tEXPIRES\tREASON\n", indent)
	for _, v := range violations {
		expires, reason := waiverExpiresAndReason(v.Waiver)
		fmt.Fprintf(w, "%s%s\t%s\t%s\t%s\t%s\n",
			indent,
			normalizeTableCell(v.RuleID),
			normalizeTableCell(v.Severity),
			normalizeTableCell(v.ResourceAddress),
			normalizeTableCell(expires),
			normalizeTableCell(reason),
		)
	}
	w.Flush()
}

func writeWaivedViolationsMarkdownTable(b *strings.Builder, violations []model.PolicyViolation) {
	b.WriteString("| Rule ID | Severity | Resource Address | Expires | Reason |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, v := range violations {
		expires, reason := waiverExpiresAndReason(v.Waiver)
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s |\n",
			escapeMarkdownTableCell(v.RuleID),
			escapeMarkdownTableCell(v.Severity),
			escapeMarkdownTableCell(v.ResourceAddress),
			escapeMarkdownTableCell(expires),
			escapeMarkdownTableCell(reason),
		))
	}
}

func sortedProviderKeys(breakdown map[string]int) []string {
	keys := make([]string, 0, len(breakdown))
	for k := range breakdown {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func formatRemediationSARIF(patches []model.RemediationPatch) (string, error) {
	if len(patches) == 0 {
		return newSARIFLog(nil, nil)
	}
	rules, results := buildRemediationPatchSARIFEntries(patches)
	return newSARIFLog(rules, results)
}

func formatRemediationReportSARIF(rep *model.RemediationReport) (string, error) {
	if rep == nil || (len(rep.Patches) == 0 && len(rep.Skipped) == 0) {
		return newSARIFLog(nil, nil)
	}

	rules := make([]sarifReportingDescriptor, 0, 2)
	results := make([]sarifResult, 0, len(rep.Patches)+len(rep.Skipped))

	if len(rep.Patches) > 0 {
		patchRules, patchResults := buildRemediationPatchSARIFEntries(rep.Patches)
		rules = append(rules, patchRules...)
		results = append(results, patchResults...)
	}

	if len(rep.Skipped) > 0 {
		rules = append(rules, sarifReportingDescriptor{
			ID:               "TFSIM-REMEDIATE-SKIPPED",
			ShortDescription: &sarifMessage{Text: "Policy violation requires manual Terraform remediation"},
		})
		for _, d := range rep.Skipped {
			loc := buildRemediationSARIFLocation(d.FilePath, d.ResourceAddress)
			results = append(results, sarifResult{
				RuleID:    "TFSIM-REMEDIATE-SKIPPED",
				Level:     "warning",
				Message:   sarifMessage{Text: fmt.Sprintf("[%s] %s: %s Guidance: %s", d.Reason, d.RuleID, d.Detail, d.Guidance)},
				Locations: []sarifLocation{loc},
			})
		}
	}

	return newSARIFLog(rules, results)
}

func buildRemediationPatchSARIFEntries(patches []model.RemediationPatch) ([]sarifReportingDescriptor, []sarifResult) {
	rules := []sarifReportingDescriptor{
		{
			ID:               "TFSIM-REMEDIATE",
			ShortDescription: &sarifMessage{Text: "Automated HCL AST remediation patch"},
		},
	}
	results := make([]sarifResult, 0, len(patches))

	for _, p := range patches {
		loc := buildRemediationSARIFLocation(p.FilePath, p.ResourceAddress)
		results = append(results, sarifResult{
			RuleID:    "TFSIM-REMEDIATE",
			Level:     "note",
			Message:   sarifMessage{Text: p.UnifiedDiff},
			Locations: []sarifLocation{loc},
		})
	}

	return rules, results
}

func buildRemediationSARIFLocation(filePath, resourceAddress string) sarifLocation {
	uri := normalizeSARIFURI(filePath)
	if uri == "" {
		uri = "main.tf"
	}
	loc := sarifLocation{
		PhysicalLocation: &sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: uri},
			Region:           &sarifRegion{StartLine: 1},
		},
	}
	if resourceAddress != "" {
		loc.LogicalLocations = []sarifLogicalLocation{
			{
				FullyQualifiedName: resourceAddress,
				Kind:               "resource",
			},
		}
	}
	return loc
}

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Skipped  int              `xml:"skipped,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Errors    int             `xml:"errors,attr"`
	Skipped   int             `xml:"skipped,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr,omitempty"`
	Body    string `xml:",chardata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
	Type    string `xml:"type,attr,omitempty"`
}

func marshalJUnitXML(name string, suites []junitTestSuite) (string, error) {
	root := junitTestSuites{
		Name:   name,
		Suites: make([]junitTestSuite, len(suites)),
	}
	for i, s := range suites {
		s.Tests = len(s.TestCases)
		s.Failures = 0
		s.Errors = 0
		s.Skipped = 0
		for _, tc := range s.TestCases {
			if tc.Failure != nil {
				s.Failures++
			}
			if tc.Skipped != nil {
				s.Skipped++
			}
		}
		root.Suites[i] = s
		root.Tests += s.Tests
		root.Failures += s.Failures
		root.Errors += s.Errors
		root.Skipped += s.Skipped
	}

	data, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshaling JUnit XML: %w", err)
	}
	return xml.Header + string(data), nil
}

func formatVerificationJUnit(res *model.VerificationResult) (string, error) {
	suiteName := strings.TrimSpace(res.PolicyPath)
	if suiteName == "" {
		suiteName = "tf-sim verify"
	}
	defaultClass := strings.TrimSpace(res.PackageName)
	if defaultClass == "" {
		defaultClass = "tf-sim.verify"
	}

	cases := make([]junitTestCase, 0, max(len(res.Diagnostics), 1))
	if len(res.Diagnostics) == 0 {
		cases = append(cases, junitTestCase{
			Name:      "policy verification",
			ClassName: defaultClass,
		})
	} else {
		for _, d := range res.Diagnostics {
			className := strings.TrimSpace(d.PolicyFile)
			if className == "" {
				className = suiteName
			}
			caseName := "diagnostic"
			switch {
			case d.ResourceType != "" && d.InvalidPath != "":
				caseName = fmt.Sprintf("%s.%s (line %d)", d.ResourceType, d.InvalidPath, d.Line)
			case d.ResourceType != "":
				caseName = fmt.Sprintf("%s (line %d)", d.ResourceType, d.Line)
			case d.PolicyFile != "":
				caseName = fmt.Sprintf("%s:%d", d.PolicyFile, d.Line)
			case d.Line > 0:
				caseName = fmt.Sprintf("line %d", d.Line)
			}

			sev := strings.TrimSpace(d.Severity)
			if sev == "" {
				sev = "ERROR"
			}

			var details []string
			if d.PolicyFile != "" {
				details = append(details, fmt.Sprintf("File: %s", d.PolicyFile))
			}
			if d.Line > 0 {
				details = append(details, fmt.Sprintf("Line: %d", d.Line))
			}
			if d.ResourceType != "" {
				details = append(details, fmt.Sprintf("Resource Type: %s", d.ResourceType))
			}
			if d.InvalidPath != "" {
				details = append(details, fmt.Sprintf("Invalid Path: %s", d.InvalidPath))
			}
			details = append(details, fmt.Sprintf("Severity: %s", sev))
			if d.Message != "" {
				details = append(details, fmt.Sprintf("Message: %s", d.Message))
			}

			cases = append(cases, junitTestCase{
				Name:      caseName,
				ClassName: className,
				Failure: &junitFailure{
					Message: d.Message,
					Type:    sev,
					Body:    strings.Join(details, "\n"),
				},
			})
		}
	}

	return marshalJUnitXML("tf-sim verify", []junitTestSuite{
		{
			Name:      suiteName,
			TestCases: cases,
		},
	})
}

func formatEvalJUnit(res *model.EvalResult) (string, error) {
	suiteName := strings.TrimSpace(res.RepoName)
	if suiteName == "" {
		suiteName = strings.TrimSpace(res.SnapshotID)
	}
	if suiteName == "" {
		suiteName = "tf-sim eval"
	}

	cases := buildPolicyViolationJUnitCases(suiteName, res.Violations, res.WaivedViolations, true)
	return marshalJUnitXML("tf-sim eval", []junitTestSuite{
		{
			Name:      suiteName,
			TestCases: cases,
		},
	})
}

func formatBlastRadiusJUnit(rep *model.BlastRadiusReport) (string, error) {
	if len(rep.RepoImpacts) == 0 {
		suiteName := strings.TrimSpace(rep.PolicyPath)
		if suiteName == "" {
			suiteName = "tf-sim backtest"
		}
		return marshalJUnitXML("tf-sim backtest", []junitTestSuite{
			{
				Name: suiteName,
				TestCases: []junitTestCase{
					{
						Name:      "blast-radius simulation",
						ClassName: "tf-sim.backtest",
					},
				},
			},
		})
	}

	suites := make([]junitTestSuite, 0, len(rep.RepoImpacts))
	for _, imp := range rep.RepoImpacts {
		repoName := strings.TrimSpace(imp.RepoName)
		if repoName == "" {
			repoName = "tf-sim.backtest"
		}
		suites = append(suites, junitTestSuite{
			Name:      repoName,
			TestCases: buildPolicyViolationJUnitCases(repoName, imp.Violations, imp.WaivedViolations, false),
		})
	}
	return marshalJUnitXML("tf-sim backtest", suites)
}

func buildPolicyViolationJUnitCases(className string, violations, waived []model.PolicyViolation, includeRemediation bool) []junitTestCase {
	cases := make([]junitTestCase, 0, len(violations)+len(waived)+1)
	if len(violations) == 0 {
		cases = append(cases, junitTestCase{
			Name:      "policy evaluation",
			ClassName: className,
		})
	} else {
		for _, v := range violations {
			ruleID := strings.TrimSpace(v.RuleID)
			if ruleID == "" {
				ruleID = "TFSIM-POLICY"
			}
			caseName := ruleID
			if strings.TrimSpace(v.ResourceAddress) != "" {
				caseName = fmt.Sprintf("%s: %s", ruleID, v.ResourceAddress)
			}
			msg := formatViolationDisplayMessage(v)
			details := []string{
				fmt.Sprintf("Rule ID: %s", ruleID),
				fmt.Sprintf("Severity: %s", v.Severity),
			}
			if v.ResourceAddress != "" {
				details = append(details, fmt.Sprintf("Resource: %s", v.ResourceAddress))
			}
			details = append(details, fmt.Sprintf("Message: %s", msg))
			if includeRemediation && v.Remediation != nil && strings.TrimSpace(v.Remediation.Description) != "" {
				details = append(details, fmt.Sprintf("Remediation: %s", v.Remediation.Description))
			}

			cases = append(cases, junitTestCase{
				Name:      caseName,
				ClassName: className,
				Failure: &junitFailure{
					Message: msg,
					Type:    strings.TrimSpace(v.Severity),
					Body:    strings.Join(details, "\n"),
				},
			})
		}
	}

	for _, v := range waived {
		ruleID := strings.TrimSpace(v.RuleID)
		if ruleID == "" {
			ruleID = "TFSIM-POLICY"
		}
		caseName := ruleID
		if strings.TrimSpace(v.ResourceAddress) != "" {
			caseName = fmt.Sprintf("%s: %s", ruleID, v.ResourceAddress)
		}
		sup := buildSARIFWaiverSuppression(v.Waiver)
		skipMsg := "Waived by policy exception"
		if len(sup) > 0 && sup[0].Justification != "" {
			skipMsg = sup[0].Justification
		}
		cases = append(cases, junitTestCase{
			Name:      caseName,
			ClassName: className,
			Skipped: &junitSkipped{
				Message: skipMsg,
				Type:    "waived",
			},
		})
	}

	return cases
}

func formatRemediationPatchesJUnit(patches []model.RemediationPatch) (string, error) {
	cases := buildRemediationPatchJUnitCases(patches)
	if len(cases) == 0 {
		cases = append(cases, junitTestCase{
			Name:      "remediation",
			ClassName: "tf-sim.remediate",
		})
	}
	return marshalJUnitXML("tf-sim remediate", []junitTestSuite{
		{
			Name:      "tf-sim remediate",
			TestCases: cases,
		},
	})
}

func formatRemediationReportJUnit(rep *model.RemediationReport) (string, error) {
	cases := make([]junitTestCase, 0, len(rep.Patches)+len(rep.Skipped)+1)
	if len(rep.Patches) == 0 {
		cases = append(cases, junitTestCase{
			Name:      "remediation",
			ClassName: "tf-sim.remediate",
		})
	} else {
		cases = append(cases, buildRemediationPatchJUnitCases(rep.Patches)...)
	}

	for _, d := range rep.Skipped {
		ruleID := strings.TrimSpace(d.RuleID)
		if ruleID == "" {
			ruleID = "TFSIM-REMEDIATE-SKIPPED"
		}
		caseName := ruleID
		if strings.TrimSpace(d.ResourceAddress) != "" {
			caseName = fmt.Sprintf("%s: %s", ruleID, d.ResourceAddress)
		}
		className := strings.TrimSpace(d.FilePath)
		if className == "" {
			className = "tf-sim.remediate"
		}
		msgParts := make([]string, 0, 3)
		if d.Reason != "" {
			msgParts = append(msgParts, fmt.Sprintf("[%s]", d.Reason))
		}
		if strings.TrimSpace(d.Detail) != "" {
			msgParts = append(msgParts, strings.TrimSpace(d.Detail))
		}
		if strings.TrimSpace(d.Guidance) != "" {
			msgParts = append(msgParts, fmt.Sprintf("Guidance: %s", strings.TrimSpace(d.Guidance)))
		}
		skipMsg := strings.Join(msgParts, " ")
		if skipMsg == "" {
			skipMsg = "Skipped for manual remediation"
		}
		cases = append(cases, junitTestCase{
			Name:      caseName,
			ClassName: className,
			Skipped: &junitSkipped{
				Message: skipMsg,
				Type:    string(d.Reason),
			},
		})
	}

	return marshalJUnitXML("tf-sim remediate", []junitTestSuite{
		{
			Name:      "tf-sim remediate",
			TestCases: cases,
		},
	})
}

func buildRemediationPatchJUnitCases(patches []model.RemediationPatch) []junitTestCase {
	cases := make([]junitTestCase, 0, len(patches))
	for _, p := range patches {
		className := strings.TrimSpace(p.FilePath)
		if className == "" {
			className = "tf-sim.remediate"
		}
		caseName := strings.TrimSpace(p.ResourceAddress)
		if strings.TrimSpace(p.RuleID) != "" {
			if caseName != "" {
				caseName = fmt.Sprintf("%s: %s", strings.TrimSpace(p.RuleID), caseName)
			} else {
				caseName = strings.TrimSpace(p.RuleID)
			}
		}
		if caseName == "" {
			caseName = "remediation patch"
		}
		cases = append(cases, junitTestCase{
			Name:      caseName,
			ClassName: className,
		})
	}
	return cases
}
