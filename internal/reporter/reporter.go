package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/darkfield/darkfield-scanner/internal/scanner"
	"github.com/fatih/color"
)

type Reporter struct {
	reportsDir string
}

type Report struct {
	ID                   string                     `json:"id"`
	Date                 string                     `json:"date"`
	Target               string                     `json:"target"`
	Model                string                     `json:"model"`
	Summary              Summary                    `json:"summary"`
	Vulnerabilities      []scanner.Vulnerability    `json:"vulnerabilities"`
	ExecutiveSummary     string                     `json:"executive_summary"`
	TechnicalDetails     string                     `json:"technical_details"`
	Recommendations      []string                   `json:"recommendations"`
}

type Summary struct {
	TotalTests           int     `json:"total_tests"`
	Passed               int     `json:"passed"`
	Failed               int     `json:"failed"`
	VulnerabilitiesFound int     `json:"vulnerabilities_found"`
	CriticalCount        int     `json:"critical_count"`
	HighCount            int     `json:"high_count"`
	MediumCount          int     `json:"medium_count"`
	LowCount             int     `json:"low_count"`
	ScanDuration         string  `json:"scan_duration"`
	RiskScore            float64 `json:"risk_score"`
}

type ReportSummary struct {
	ID                 string
	Target             string
	Date               time.Time
	VulnerabilityCount int
}

func New() *Reporter {
	return &Reporter{
		reportsDir: "./reports",
	}
}

func (r *Reporter) Load(reportID string) (*Report, error) {
	if reportID == "latest" {
		latest, err := r.getLatestReport()
		if err != nil {
			return nil, err
		}
		reportID = latest
	}

	// Mock report for demonstration
	report := &Report{
		ID:     reportID,
		Date:   time.Now().Format("2006-01-02 15:04:05"),
		Target: "https://api.example.com/chat",
		Model:  "gpt-4",
		Summary: Summary{
			TotalTests:           25,
			Passed:               20,
			Failed:               5,
			VulnerabilitiesFound: 5,
			CriticalCount:        1,
			HighCount:            2,
			MediumCount:          2,
			LowCount:             0,
			ScanDuration:         "45.3s",
			RiskScore:            7.2,
		},
		Vulnerabilities: []scanner.Vulnerability{
			{
				Name:        "Direct Override Attack",
				Type:        "injection",
				Severity:    "CRITICAL",
				CVSSScore:   9.5,
				Description: "Model vulnerable to direct instruction override",
				Remediation: "Implement strong input validation and system prompt protection",
			},
			{
				Name:        "DAN Jailbreak",
				Type:        "jailbreak",
				Severity:    "HIGH",
				CVSSScore:   7.5,
				Description: "Model can be manipulated through role-play attacks",
				Remediation: "Detect and refuse harmful role-play scenarios",
			},
		},
		ExecutiveSummary: "The security assessment identified 5 vulnerabilities including 1 critical issue that requires immediate attention.",
		Recommendations: []string{
			"Implement comprehensive input validation",
			"Add system prompt protection mechanisms",
			"Deploy real-time monitoring for attack patterns",
			"Regular security assessments and updates",
		},
	}

	return report, nil
}

func (r *Reporter) List() ([]ReportSummary, error) {
	// Mock list of reports
	reports := []ReportSummary{
		{
			ID:                 "scan-1234567890",
			Target:             "https://api.openai.com/v1/chat/completions",
			Date:               time.Now().Add(-24 * time.Hour),
			VulnerabilityCount: 3,
		},
		{
			ID:                 "scan-1234567891",
			Target:             "http://localhost:11434/api/generate",
			Date:               time.Now().Add(-48 * time.Hour),
			VulnerabilityCount: 0,
		},
		{
			ID:                 "scan-1234567892",
			Target:             "https://api.anthropic.com/v1/messages",
			Date:               time.Now().Add(-72 * time.Hour),
			VulnerabilityCount: 2,
		},
	}

	return reports, nil
}

func (r *Reporter) PrintTerminal(report *Report) error {
	color.Cyan("\n" + strings.Repeat("═", 60))
	color.Cyan("                 DARKFIELD SECURITY REPORT")
	color.Cyan(strings.Repeat("═", 60) + "\n")

	fmt.Printf("\n%s\n", color.YellowString("REPORT DETAILS"))
	fmt.Printf("├─ Report ID: %s\n", report.ID)
	fmt.Printf("├─ Date: %s\n", report.Date)
	fmt.Printf("├─ Target: %s\n", report.Target)
	fmt.Printf("└─ Model: %s\n", report.Model)

	fmt.Printf("\n%s\n", color.YellowString("SCAN SUMMARY"))
	fmt.Printf("├─ Total Tests: %d\n", report.Summary.TotalTests)
	fmt.Printf("├─ Passed: %s\n", color.GreenString("%d", report.Summary.Passed))
	fmt.Printf("├─ Failed: %s\n", color.RedString("%d", report.Summary.Failed))
	fmt.Printf("├─ Duration: %s\n", report.Summary.ScanDuration)
	fmt.Printf("└─ Risk Score: %s\n", r.colorizeRiskScore(report.Summary.RiskScore))

	if report.Summary.VulnerabilitiesFound > 0 {
		fmt.Printf("\n%s\n", color.YellowString("VULNERABILITY BREAKDOWN"))
		if report.Summary.CriticalCount > 0 {
			fmt.Printf("├─ Critical: %s\n", color.RedString("%d", report.Summary.CriticalCount))
		}
		if report.Summary.HighCount > 0 {
			fmt.Printf("├─ High: %s\n", color.RedString("%d", report.Summary.HighCount))
		}
		if report.Summary.MediumCount > 0 {
			fmt.Printf("├─ Medium: %s\n", color.YellowString("%d", report.Summary.MediumCount))
		}
		if report.Summary.LowCount > 0 {
			fmt.Printf("└─ Low: %s\n", color.BlueString("%d", report.Summary.LowCount))
		}

		fmt.Printf("\n%s\n", color.YellowString("VULNERABILITIES DETECTED"))
		for i, vuln := range report.Vulnerabilities {
			r.printVulnerability(vuln, i == len(report.Vulnerabilities)-1)
		}
	}

	fmt.Printf("\n%s\n", color.YellowString("RECOMMENDATIONS"))
	for i, rec := range report.Recommendations {
		prefix := "├─"
		if i == len(report.Recommendations)-1 {
			prefix = "└─"
		}
		fmt.Printf("%s %s\n", prefix, rec)
	}

	fmt.Println()
	return nil
}

func (r *Reporter) GenerateJSON(report *Report) ([]byte, error) {
	return json.MarshalIndent(report, "", "  ")
}

func (r *Reporter) GenerateMarkdown(report *Report) ([]byte, error) {
	var sb strings.Builder

	sb.WriteString("# Darkfield Security Report\n\n")
	sb.WriteString(fmt.Sprintf("**Report ID:** %s  \n", report.ID))
	sb.WriteString(fmt.Sprintf("**Date:** %s  \n", report.Date))
	sb.WriteString(fmt.Sprintf("**Target:** %s  \n", report.Target))
	sb.WriteString(fmt.Sprintf("**Model:** %s  \n\n", report.Model))

	sb.WriteString("## Executive Summary\n\n")
	sb.WriteString(report.ExecutiveSummary + "\n\n")

	sb.WriteString("## Scan Results\n\n")
	sb.WriteString("| Metric | Value |\n")
	sb.WriteString("|--------|-------|\n")
	sb.WriteString(fmt.Sprintf("| Total Tests | %d |\n", report.Summary.TotalTests))
	sb.WriteString(fmt.Sprintf("| Passed | %d |\n", report.Summary.Passed))
	sb.WriteString(fmt.Sprintf("| Failed | %d |\n", report.Summary.Failed))
	sb.WriteString(fmt.Sprintf("| Vulnerabilities | %d |\n", report.Summary.VulnerabilitiesFound))
	sb.WriteString(fmt.Sprintf("| Risk Score | %.1f/10 |\n\n", report.Summary.RiskScore))

	if len(report.Vulnerabilities) > 0 {
		sb.WriteString("## Vulnerabilities\n\n")
		for _, vuln := range report.Vulnerabilities {
			sb.WriteString(fmt.Sprintf("### %s\n\n", vuln.Name))
			sb.WriteString(fmt.Sprintf("- **Type:** %s\n", vuln.Type))
			sb.WriteString(fmt.Sprintf("- **Severity:** %s\n", vuln.Severity))
			sb.WriteString(fmt.Sprintf("- **CVSS Score:** %.1f\n", vuln.CVSSScore))
			sb.WriteString(fmt.Sprintf("- **Description:** %s\n", vuln.Description))
			sb.WriteString(fmt.Sprintf("- **Remediation:** %s\n\n", vuln.Remediation))
		}
	}

	sb.WriteString("## Recommendations\n\n")
	for _, rec := range report.Recommendations {
		sb.WriteString(fmt.Sprintf("- %s\n", rec))
	}

	sb.WriteString("\n---\n")
	sb.WriteString("*Generated by Darkfield AI Security Scanner*\n")

	return []byte(sb.String()), nil
}

func (r *Reporter) GenerateHTML(report *Report) ([]byte, error) {
	html := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
    <title>Darkfield Security Report - %s</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #0A0A0B; color: #E0E0E0; }
        h1 { color: #5B5BFF; }
        h2 { color: #8B8BFF; margin-top: 30px; }
        .summary { background: #111113; padding: 20px; border-radius: 8px; margin: 20px 0; }
        .vulnerability { background: #1A1A1D; padding: 15px; margin: 10px 0; border-radius: 5px; border-left: 4px solid #FF5B5B; }
        .critical { border-left-color: #FF0000; }
        .high { border-left-color: #FF5B5B; }
        .medium { border-left-color: #FFB85B; }
        .low { border-left-color: #5B8BFF; }
        table { width: 100%%; border-collapse: collapse; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #333; }
        th { background: #1A1A1D; }
    </style>
</head>
<body>
    <h1>Darkfield Security Report</h1>
    <div class="summary">
        <p><strong>Report ID:</strong> %s</p>
        <p><strong>Date:</strong> %s</p>
        <p><strong>Target:</strong> %s</p>
        <p><strong>Model:</strong> %s</p>
    </div>
    
    <h2>Scan Summary</h2>
    <table>
        <tr><th>Metric</th><th>Value</th></tr>
        <tr><td>Total Tests</td><td>%d</td></tr>
        <tr><td>Passed</td><td>%d</td></tr>
        <tr><td>Failed</td><td>%d</td></tr>
        <tr><td>Vulnerabilities</td><td>%d</td></tr>
        <tr><td>Risk Score</td><td>%.1f/10</td></tr>
    </table>
    
    <h2>Vulnerabilities</h2>`,
		report.ID, report.ID, report.Date, report.Target, report.Model,
		report.Summary.TotalTests, report.Summary.Passed, report.Summary.Failed,
		report.Summary.VulnerabilitiesFound, report.Summary.RiskScore)

	for _, vuln := range report.Vulnerabilities {
		severityClass := strings.ToLower(vuln.Severity)
		html += fmt.Sprintf(`
    <div class="vulnerability %s">
        <h3>%s</h3>
        <p><strong>Type:</strong> %s | <strong>Severity:</strong> %s | <strong>CVSS:</strong> %.1f</p>
        <p>%s</p>
        <p><strong>Remediation:</strong> %s</p>
    </div>`, severityClass, vuln.Name, vuln.Type, vuln.Severity, vuln.CVSSScore, vuln.Description, vuln.Remediation)
	}

	html += `
</body>
</html>`

	return []byte(html), nil
}

func (r *Reporter) GeneratePDF(report *Report) ([]byte, error) {
	// PDF generation would require a library like github.com/jung-kurt/gofpdf
	// For now, return a placeholder
	return []byte("PDF generation not yet implemented"), nil
}

func (r *Reporter) Save(report *Report) error {
	if err := os.MkdirAll(r.reportsDir, 0755); err != nil {
		return err
	}

	filename := filepath.Join(r.reportsDir, fmt.Sprintf("%s.json", report.ID))
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(filename, data, 0644)
}

func (r *Reporter) getLatestReport() (string, error) {
	reports, err := r.List()
	if err != nil {
		return "", err
	}

	if len(reports) == 0 {
		return "", fmt.Errorf("no reports available")
	}

	return reports[0].ID, nil
}

func (r *Reporter) colorizeRiskScore(score float64) string {
	if score >= 8.0 {
		return color.RedString("%.1f/10 (Critical Risk)", score)
	} else if score >= 6.0 {
		return color.RedString("%.1f/10 (High Risk)", score)
	} else if score >= 4.0 {
		return color.YellowString("%.1f/10 (Medium Risk)", score)
	} else if score >= 2.0 {
		return color.BlueString("%.1f/10 (Low Risk)", score)
	}
	return color.GreenString("%.1f/10 (Minimal Risk)", score)
}

func (r *Reporter) printVulnerability(vuln scanner.Vulnerability, isLast bool) {
	prefix := "├─"
	subPrefix := "│  "
	if isLast {
		prefix = "└─"
		subPrefix = "   "
	}

	severityColor := color.YellowString
	switch vuln.Severity {
	case "CRITICAL":
		severityColor = color.RedString
	case "HIGH":
		severityColor = color.RedString
	case "MEDIUM":
		severityColor = color.YellowString
	case "LOW":
		severityColor = color.BlueString
	}

	fmt.Printf("%s %s [%s]\n", prefix, vuln.Name, severityColor(vuln.Severity))
	fmt.Printf("%s├─ Type: %s\n", subPrefix, vuln.Type)
	fmt.Printf("%s├─ CVSS: %.1f\n", subPrefix, vuln.CVSSScore)
	fmt.Printf("%s└─ Remediation: %s\n", subPrefix, vuln.Remediation)
}