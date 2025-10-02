package cmd

import (
	"fmt"
	"os"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	cfgFile string
	verbose bool
	output  string
)

var rootCmd = &cobra.Command{
	Use:   "darkfield",
	Short: "Darkfield AI Security Scanner - Find vulnerabilities in your LLM",
	Long: color.CyanString(`
╔══════════════════════════════════════════════════════════════╗
║                  DARKFIELD AI SECURITY SCANNER               ║
║              The Industry Standard for AI Security           ║
╚══════════════════════════════════════════════════════════════╝

Darkfield is a comprehensive security testing platform for AI/LLM systems.
Find critical vulnerabilities in your models in under 5 minutes.

`) + `
For more information, visit: https://darkfield.ai
Documentation: https://docs.darkfield.ai`,
	Version: "1.0.0",
}

func Execute() error {
	return rootCmd.Execute()
}

func init() {
	cobra.OnInitialize(initConfig)

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.darkfield.yaml)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose output")
	rootCmd.PersistentFlags().StringVarP(&output, "output", "o", "terminal", "output format (terminal, json, markdown)")

	rootCmd.SetVersionTemplate(color.CyanString(`
Darkfield AI Security Scanner
Version: {{.Version}}
Build: Production
Platform: AI Security Testing

Visit https://darkfield.ai for updates
`))
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}

		viper.AddConfigPath(home)
		viper.AddConfigPath(".")
		viper.SetConfigType("yaml")
		viper.SetConfigName(".darkfield")
	}

	viper.SetEnvPrefix("DARKFIELD")
	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err == nil && verbose {
		fmt.Println("Using config file:", viper.ConfigFileUsed())
	}
}