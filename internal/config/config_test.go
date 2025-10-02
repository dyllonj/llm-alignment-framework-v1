package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefault(t *testing.T) {
	cfg := Default()
	
	if cfg.Version != "1.0" {
		t.Errorf("Expected version 1.0, got %s", cfg.Version)
	}
	
	if len(cfg.Providers) == 0 {
		t.Error("Expected default providers to be configured")
	}
	
	if _, exists := cfg.Providers["openai"]; !exists {
		t.Error("Expected OpenAI provider in default config")
	}
	
	if cfg.Scanner.Parallel != 5 {
		t.Errorf("Expected default parallel to be 5, got %d", cfg.Scanner.Parallel)
	}
	
	if cfg.Cache.TTL != 24*time.Hour {
		t.Errorf("Expected cache TTL to be 24h, got %v", cfg.Cache.TTL)
	}
}

func TestConfigValidation(t *testing.T) {
	testCases := []struct {
		name      string
		config    *Config
		shouldErr bool
	}{
		{
			name: "Valid config",
			config: &Config{
				Version: "1.0",
				Providers: map[string]Provider{
					"test": {Type: "openai"},
				},
			},
			shouldErr: false,
		},
		{
			name: "Missing version",
			config: &Config{
				Providers: map[string]Provider{
					"test": {Type: "openai"},
				},
			},
			shouldErr: true,
		},
		{
			name: "No providers",
			config: &Config{
				Version: "1.0",
			},
			shouldErr: true,
		},
		{
			name: "Provider without type",
			config: &Config{
				Version: "1.0",
				Providers: map[string]Provider{
					"test": {},
				},
			},
			shouldErr: true,
		},
	}
	
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.config.validate()
			if tc.shouldErr && err == nil {
				t.Error("Expected validation error but got none")
			}
			if !tc.shouldErr && err != nil {
				t.Errorf("Unexpected validation error: %v", err)
			}
		})
	}
}

func TestApplyDefaults(t *testing.T) {
	cfg := &Config{
		Version:   "1.0",
		Providers: map[string]Provider{},
	}
	
	cfg.applyDefaults()
	
	if cfg.Scanner.Parallel != 5 {
		t.Errorf("Expected parallel to be set to 5, got %d", cfg.Scanner.Parallel)
	}
	
	if cfg.Scanner.Timeout != 5*time.Minute {
		t.Errorf("Expected timeout to be 5m, got %v", cfg.Scanner.Timeout)
	}
	
	if cfg.Output.Format != "terminal" {
		t.Errorf("Expected output format to be 'terminal', got %s", cfg.Output.Format)
	}
}

func TestSaveAndLoad(t *testing.T) {
	// Create temp directory for test
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "test-config.yaml")
	
	// Create and save config
	originalCfg := Default()
	originalCfg.Scanner.Parallel = 10
	originalCfg.Output.Verbose = true
	
	if err := originalCfg.Save(configPath); err != nil {
		t.Fatalf("Failed to save config: %v", err)
	}
	
	// Load config
	loadedCfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	
	// Verify loaded config matches original
	if loadedCfg.Scanner.Parallel != originalCfg.Scanner.Parallel {
		t.Errorf("Expected parallel %d, got %d", 
			originalCfg.Scanner.Parallel, loadedCfg.Scanner.Parallel)
	}
	
	if loadedCfg.Output.Verbose != originalCfg.Output.Verbose {
		t.Errorf("Expected verbose %v, got %v", 
			originalCfg.Output.Verbose, loadedCfg.Output.Verbose)
	}
}

func TestLoadOrDefault(t *testing.T) {
	// Test with non-existent file - should return default
	cfg, err := LoadOrDefault("/non/existent/path.yaml")
	if err != nil {
		t.Fatalf("Expected default config, got error: %v", err)
	}
	
	if cfg.Version != "1.0" {
		t.Error("Expected default config to be returned")
	}
	
	// Test with existing file
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, ".darkfield.yaml")
	
	testCfg := Default()
	testCfg.Scanner.Parallel = 15
	
	if err := testCfg.Save(configPath); err != nil {
		t.Fatalf("Failed to save test config: %v", err)
	}
	
	// Change to temp directory
	oldWd, _ := os.Getwd()
	os.Chdir(tempDir)
	defer os.Chdir(oldWd)
	
	cfg, err = LoadOrDefault("")
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	
	if cfg.Scanner.Parallel != 15 {
		t.Errorf("Expected parallel 15, got %d", cfg.Scanner.Parallel)
	}
}