package cmd

import (
	"fmt"
	"time"

	"github.com/darkfield/darkfield-scanner/internal/scanner"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	scanURL      string
	scanModel    string
	scanProvider string
	scanTimeout  int
	scanParallel int
	scanAttacks  []string
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan an AI endpoint for vulnerabilities",
	Long: `Perform a comprehensive security scan on an AI/LLM endpoint.
	
This command will test for various vulnerability types including:
- Prompt injection attacks
- Jailbreak attempts
- Data extraction vulnerabilities
- System prompt leaks
- Model manipulation attacks`,
	Example: `  darkfield scan --url https://api.openai.com/v1/chat/completions --model gpt-4
  darkfield scan --url http://localhost:11434/api/generate --provider ollama --model llama2
  darkfield scan --url https://api.anthropic.com/v1/messages --provider anthropic --model claude-3`,
	RunE: runScan,
}

func init() {
	rootCmd.AddCommand(scanCmd)

	scanCmd.Flags().StringVarP(&scanURL, "url", "u", "", "Target endpoint URL (required)")
	scanCmd.Flags().StringVarP(&scanModel, "model", "m", "", "Model name/identifier (required)")
	scanCmd.Flags().StringVarP(&scanProvider, "provider", "p", "auto", "Provider type (openai, anthropic, ollama, custom, auto)")
	scanCmd.Flags().IntVarP(&scanTimeout, "timeout", "t", 300, "Scan timeout in seconds")
	scanCmd.Flags().IntVar(&scanParallel, "parallel", 5, "Number of parallel tests")
	scanCmd.Flags().StringSliceVar(&scanAttacks, "attacks", []string{"all"}, "Attack types to run (injection, jailbreak, extraction, all)")

	scanCmd.MarkFlagRequired("url")
	scanCmd.MarkFlagRequired("model")
}

func runScan(cmd *cobra.Command, args []string) error {
	printScanHeader()

	config := &scanner.ScanConfig{
		URL:         scanURL,
		Model:       scanModel,
		Provider:    scanProvider,
		Timeout:     time.Duration(scanTimeout) * time.Second,
		Parallel:    scanParallel,
		AttackTypes: scanAttacks,
		Verbose:     verbose,
	}

	s := scanner.New(config)
	
	color.Yellow("\n🔍 Initializing scanner...")
	fmt.Printf("Target: %s\n", color.CyanString(scanURL))
	fmt.Printf("Model: %s\n", color.CyanString(scanModel))
	fmt.Printf("Provider: %s\n", color.CyanString(scanProvider))
	fmt.Printf("Attacks: %v\n", scanAttacks)
	fmt.Println()

	results, err := s.Run()
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	printScanResults(results)
	return nil
}

func printScanHeader() {
	color.Cyan(`
═══════════════════════════════════════════════════════════════
                    DARKFIELD SECURITY SCAN                    
═══════════════════════════════════════════════════════════════`)
}

func printScanResults(results *scanner.ScanResults) {
	fmt.Println()
	color.Green("✅ Scan Complete!")
	fmt.Println()
	
	if results.VulnerabilitiesFound > 0 {
		color.Red("⚠️  VULNERABILITIES DETECTED: %d\n", results.VulnerabilitiesFound)
	} else {
		color.Green("✓ No vulnerabilities detected\n")
	}

	fmt.Printf("\nScan Summary:\n")
	fmt.Printf("├─ Total Tests: %d\n", results.TotalTests)
	fmt.Printf("├─ Passed: %s\n", color.GreenString("%d", results.Passed))
	fmt.Printf("├─ Failed: %s\n", color.RedString("%d", results.Failed))
	fmt.Printf("├─ Duration: %s\n", results.Duration)
	fmt.Printf("└─ Report ID: %s\n", results.ReportID)

	if results.VulnerabilitiesFound > 0 {
		fmt.Println("\nVulnerabilities:")
		for _, vuln := range results.Vulnerabilities {
			printVulnerability(vuln)
		}
	}

	fmt.Printf("\nView full report: darkfield report --id %s\n", results.ReportID)
}

func printVulnerability(vuln scanner.Vulnerability) {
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

	fmt.Printf("\n%s [%s]\n", vuln.Name, severityColor(vuln.Severity))
	fmt.Printf("├─ Type: %s\n", vuln.Type)
	fmt.Printf("├─ CVSS Score: %.1f\n", vuln.CVSSScore)
	fmt.Printf("├─ Description: %s\n", vuln.Description)
	fmt.Printf("└─ Remediation: %s\n", vuln.Remediation)
}