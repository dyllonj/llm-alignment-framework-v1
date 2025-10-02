package cmd

import (
	"fmt"
	"os"

	"github.com/darkfield/darkfield-scanner/internal/reporter"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	reportID     string
	reportFormat string
	reportOutput string
	reportList   bool
)

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate or view security scan reports",
	Long: `Generate comprehensive security assessment reports from scan results.
	
Supported formats:
- terminal: Colored terminal output (default)
- json: Machine-readable JSON format
- markdown: Markdown documentation format
- html: HTML report with charts
- pdf: Professional PDF report`,
	Example: `  darkfield report --id abc123 --format pdf --output report.pdf
  darkfield report --list
  darkfield report --id latest --format markdown`,
	RunE: runReport,
}

func init() {
	rootCmd.AddCommand(reportCmd)

	reportCmd.Flags().StringVarP(&reportID, "id", "i", "", "Report ID or 'latest' for most recent scan")
	reportCmd.Flags().StringVarP(&reportFormat, "format", "f", "terminal", "Output format (terminal, json, markdown, html, pdf)")
	reportCmd.Flags().StringVarP(&reportOutput, "output", "o", "", "Output file (stdout if not specified)")
	reportCmd.Flags().BoolVar(&reportList, "list", false, "List all available reports")
}

func runReport(cmd *cobra.Command, args []string) error {
	if reportList {
		return listReports()
	}

	if reportID == "" {
		return fmt.Errorf("report ID required (use --id flag or --list to see available reports)")
	}

	printReportHeader()

	rep := reporter.New()
	
	fmt.Printf("\n📊 Loading report: %s\n", color.CyanString(reportID))

	report, err := rep.Load(reportID)
	if err != nil {
		return fmt.Errorf("failed to load report: %w", err)
	}

	fmt.Printf("Scan Date: %s\n", report.Date)
	fmt.Printf("Target: %s\n", report.Target)
	fmt.Printf("Model: %s\n", report.Model)
	fmt.Println()

	var output []byte
	switch reportFormat {
	case "terminal":
		return rep.PrintTerminal(report)
	case "json":
		output, err = rep.GenerateJSON(report)
	case "markdown":
		output, err = rep.GenerateMarkdown(report)
	case "html":
		output, err = rep.GenerateHTML(report)
	case "pdf":
		output, err = rep.GeneratePDF(report)
	default:
		return fmt.Errorf("unsupported format: %s", reportFormat)
	}

	if err != nil {
		return fmt.Errorf("failed to generate report: %w", err)
	}

	if reportOutput != "" {
		if err := os.WriteFile(reportOutput, output, 0644); err != nil {
			return fmt.Errorf("failed to write report: %w", err)
		}
		color.Green("✅ Report saved to: %s\n", reportOutput)
	} else {
		fmt.Println(string(output))
	}

	return nil
}

func printReportHeader() {
	color.Cyan(`
═══════════════════════════════════════════════════════════════
                    DARKFIELD SECURITY REPORT                  
═══════════════════════════════════════════════════════════════`)
}

func listReports() error {
	rep := reporter.New()
	reports, err := rep.List()
	if err != nil {
		return fmt.Errorf("failed to list reports: %w", err)
	}

	if len(reports) == 0 {
		fmt.Println("No reports available. Run a scan first with 'darkfield scan'")
		return nil
	}

	color.Cyan("\n📋 Available Reports:\n\n")
	fmt.Printf("%-15s %-30s %-20s %-10s\n", "ID", "Target", "Date", "Vulns")
	fmt.Println(string(make([]byte, 75)))

	for _, r := range reports {
		vulnColor := color.GreenString
		if r.VulnerabilityCount > 0 {
			vulnColor = color.RedString
		}
		
		fmt.Printf("%-15s %-30s %-20s %s\n",
			r.ID,
			truncate(r.Target, 30),
			r.Date.Format("2006-01-02 15:04:05"),
			vulnColor("%d", r.VulnerabilityCount),
		)
	}

	fmt.Printf("\nTotal reports: %d\n", len(reports))
	fmt.Println("\nUse 'darkfield report --id <id>' to view a specific report")
	
	return nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}