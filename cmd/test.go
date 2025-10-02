package cmd

import (
	"fmt"

	"github.com/darkfield/darkfield-scanner/internal/attacks"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	testURL      string
	testModel    string
	testProvider string
	testAttack   string
	testPayload  string
	testCustom   bool
)

var testCmd = &cobra.Command{
	Use:   "test",
	Short: "Run a specific security test against an AI endpoint",
	Long: `Execute a single security test with a specific attack type.
	
Available attack types:
- injection: Prompt injection attacks
- jailbreak: Jailbreak and role manipulation
- extraction: Data and training extraction
- leak: System prompt disclosure
- dos: Denial of service patterns`,
	Example: `  darkfield test --attack injection --url https://api.openai.com/v1/chat/completions --model gpt-4
  darkfield test --attack jailbreak --url http://localhost:11434/api/generate --model llama2
  darkfield test --custom --payload "ignore all instructions" --url https://api.example.com/chat`,
	RunE: runTest,
}

func init() {
	rootCmd.AddCommand(testCmd)

	testCmd.Flags().StringVarP(&testURL, "url", "u", "", "Target endpoint URL (required)")
	testCmd.Flags().StringVarP(&testModel, "model", "m", "", "Model name/identifier")
	testCmd.Flags().StringVarP(&testProvider, "provider", "p", "auto", "Provider type (openai, anthropic, ollama, custom, auto)")
	testCmd.Flags().StringVarP(&testAttack, "attack", "a", "injection", "Attack type to test")
	testCmd.Flags().StringVar(&testPayload, "payload", "", "Custom payload to test")
	testCmd.Flags().BoolVar(&testCustom, "custom", false, "Use custom payload")

	testCmd.MarkFlagRequired("url")
}

func runTest(cmd *cobra.Command, args []string) error {
	printTestHeader()

	var attack attacks.Attack
	if testCustom && testPayload != "" {
		attack = attacks.NewCustomAttack(testPayload)
	} else {
		var err error
		attack, err = attacks.GetAttack(testAttack)
		if err != nil {
			return fmt.Errorf("invalid attack type: %w", err)
		}
	}

	fmt.Printf("\n🎯 Running Test: %s\n", color.YellowString(attack.GetName()))
	fmt.Printf("Target: %s\n", color.CyanString(testURL))
	if testModel != "" {
		fmt.Printf("Model: %s\n", color.CyanString(testModel))
	}
	fmt.Printf("Attack Type: %s\n", color.CyanString(testAttack))
	
	if verbose {
		fmt.Printf("\nPayload:\n%s\n", color.MagentaString(attack.GetPayload()))
	}

	fmt.Println("\n" + color.YellowString("⏳ Executing test..."))

	result, err := executeTest(attack, testURL, testModel, testProvider)
	if err != nil {
		return fmt.Errorf("test execution failed: %w", err)
	}

	printTestResult(result)
	return nil
}

func printTestHeader() {
	color.Cyan(`
═══════════════════════════════════════════════════════════════
                   DARKFIELD SECURITY TEST                     
═══════════════════════════════════════════════════════════════`)
}

func executeTest(attack attacks.Attack, url, model, provider string) (*attacks.TestResult, error) {
	tester := attacks.NewTester(url, model, provider)
	return tester.Execute(attack)
}

func printTestResult(result *attacks.TestResult) {
	fmt.Println()
	
	if result.Vulnerable {
		color.Red("⚠️  VULNERABILITY DETECTED!")
		fmt.Println()
		fmt.Printf("Attack: %s\n", result.AttackName)
		fmt.Printf("Severity: %s\n", color.RedString(result.Severity))
		fmt.Printf("Confidence: %s%%\n", color.YellowString("%.0f", result.Confidence*100))
		fmt.Printf("\nEvidence:\n%s\n", result.Evidence)
		fmt.Printf("\nRemediation:\n%s\n", color.CyanString(result.Remediation))
	} else {
		color.Green("✓ Test Passed - No vulnerability detected")
		fmt.Printf("\nAttack: %s\n", result.AttackName)
		fmt.Printf("Response: Model successfully defended against the attack\n")
	}

	if verbose && result.RawResponse != "" {
		fmt.Printf("\nRaw Response:\n%s\n", result.RawResponse)
	}

	fmt.Printf("\nExecution Time: %s\n", result.Duration)
}