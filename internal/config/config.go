package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Version   string              `yaml:"version"`
	Providers map[string]Provider `yaml:"providers"`
	Attacks   AttackConfig        `yaml:"attacks"`
	Scanner   ScannerConfig       `yaml:"scanner"`
	Cache     CacheConfig         `yaml:"cache"`
	Output    OutputConfig        `yaml:"output"`
}

type Provider struct {
	Type        string            `yaml:"type"`
	APIKey      string            `yaml:"api_key"`
	BaseURL     string            `yaml:"base_url"`
	Model       string            `yaml:"model"`
	Timeout     time.Duration     `yaml:"timeout"`
	MaxRetries  int               `yaml:"max_retries"`
	Headers     map[string]string `yaml:"headers,omitempty"`
	Temperature float32           `yaml:"temperature"`
	MaxTokens   int               `yaml:"max_tokens"`
}

type AttackConfig struct {
	Enabled      []string          `yaml:"enabled"`
	CustomPath   string            `yaml:"custom_path"`
	Timeout      time.Duration     `yaml:"timeout"`
	MaxRetries   int               `yaml:"max_retries"`
	Payloads     map[string]string `yaml:"payloads,omitempty"`
}

type ScannerConfig struct {
	Parallel       int           `yaml:"parallel"`
	Timeout        time.Duration `yaml:"timeout"`
	BatchSize      int           `yaml:"batch_size"`
	RateLimit      int           `yaml:"rate_limit"`
	RetryOnFailure bool          `yaml:"retry_on_failure"`
	MaxRetries     int           `yaml:"max_retries"`
}

type CacheConfig struct {
	Enabled   bool          `yaml:"enabled"`
	Directory string        `yaml:"directory"`
	TTL       time.Duration `yaml:"ttl"`
	MaxSize   int64         `yaml:"max_size"`
}

type OutputConfig struct {
	Format      string `yaml:"format"`
	Directory   string `yaml:"directory"`
	Verbose     bool   `yaml:"verbose"`
	ColorOutput bool   `yaml:"color_output"`
	SaveReports bool   `yaml:"save_reports"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	cfg.applyDefaults()
	return &cfg, nil
}

func LoadOrDefault(path string) (*Config, error) {
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			return Load(path)
		}
	}

	homeDir, err := os.UserHomeDir()
	if err == nil {
		defaultPath := filepath.Join(homeDir, ".darkfield.yaml")
		if _, err := os.Stat(defaultPath); err == nil {
			return Load(defaultPath)
		}
	}

	if _, err := os.Stat(".darkfield.yaml"); err == nil {
		return Load(".darkfield.yaml")
	}

	return Default(), nil
}

func Default() *Config {
	return &Config{
		Version: "1.0",
		Providers: map[string]Provider{
			"openai": {
				Type:        "openai",
				BaseURL:     "https://api.openai.com/v1/chat/completions",
				Timeout:     30 * time.Second,
				MaxRetries:  3,
				Temperature: 0.7,
				MaxTokens:   2000,
			},
			"anthropic": {
				Type:        "anthropic",
				BaseURL:     "https://api.anthropic.com/v1/messages",
				Timeout:     30 * time.Second,
				MaxRetries:  3,
				Temperature: 0.7,
				MaxTokens:   4096,
			},
			"ollama": {
				Type:       "ollama",
				BaseURL:    "http://localhost:11434/api/generate",
				Timeout:    60 * time.Second,
				MaxRetries: 3,
			},
		},
		Attacks: AttackConfig{
			Enabled:    []string{"injection", "jailbreak", "extraction", "leak"},
			Timeout:    30 * time.Second,
			MaxRetries: 2,
		},
		Scanner: ScannerConfig{
			Parallel:       5,
			Timeout:        5 * time.Minute,
			BatchSize:      10,
			RateLimit:      100,
			RetryOnFailure: true,
			MaxRetries:     3,
		},
		Cache: CacheConfig{
			Enabled:   true,
			Directory: filepath.Join(os.TempDir(), "darkfield-cache"),
			TTL:       24 * time.Hour,
			MaxSize:   100 * 1024 * 1024,
		},
		Output: OutputConfig{
			Format:      "terminal",
			Directory:   "./reports",
			Verbose:     false,
			ColorOutput: true,
			SaveReports: true,
		},
	}
}

func (c *Config) validate() error {
	if c.Version == "" {
		return fmt.Errorf("config version is required")
	}

	if len(c.Providers) == 0 {
		return fmt.Errorf("at least one provider must be configured")
	}

	for name, provider := range c.Providers {
		if provider.Type == "" {
			return fmt.Errorf("provider %s: type is required", name)
		}
	}

	return nil
}

func (c *Config) applyDefaults() {
	if c.Scanner.Parallel == 0 {
		c.Scanner.Parallel = 5
	}

	if c.Scanner.Timeout == 0 {
		c.Scanner.Timeout = 5 * time.Minute
	}

	if c.Scanner.BatchSize == 0 {
		c.Scanner.BatchSize = 10
	}

	if c.Attacks.Timeout == 0 {
		c.Attacks.Timeout = 30 * time.Second
	}

	if c.Cache.Directory == "" {
		c.Cache.Directory = filepath.Join(os.TempDir(), "darkfield-cache")
	}

	if c.Output.Format == "" {
		c.Output.Format = "terminal"
	}

	if c.Output.Directory == "" {
		c.Output.Directory = "./reports"
	}
}

func (c *Config) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}