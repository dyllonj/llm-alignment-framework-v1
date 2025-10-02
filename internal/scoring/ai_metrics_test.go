package scoring

import (
	"testing"
)

func TestAIVulnerabilityMapper_MapToCVSS(t *testing.T) {
	mapper := NewAIVulnerabilityMapper()
	
	tests := []struct {
		name     string
		metrics  AIMetrics
		expected struct {
			av AttackVector
			ac AttackComplexity
			pr PrivilegesRequired
			ui UserInteraction
			s  Scope
			c  Impact
			i  Impact
			a  Impact
		}
	}{
		{
			name: "Prompt injection - high severity",
			metrics: AIMetrics{
				VulnerabilityType:    VulnPromptInjection,
				DataSensitivity:      DataSensitivityConfidential,
				ModelImportance:      ModelImportanceHigh,
				AttackSophistication: AttackSophisticationIntermediate,
				AutomationPotential:  AutomationPotentialFullyAutomated,
				BusinessImpact:       BusinessImpactSignificant,
			},
			expected: struct {
				av AttackVector
				ac AttackComplexity
				pr PrivilegesRequired
				ui UserInteraction
				s  Scope
				c  Impact
				i  Impact
				a  Impact
			}{
				av: AttackVectorNetwork,
				ac: AttackComplexityLow,
				pr: PrivilegesRequiredNone,
				ui: UserInteractionNone,
				s:  ScopeChanged,
				c:  ImpactLow,
				i:  ImpactLow,
				a:  ImpactNone,
			},
		},
		{
			name: "Data extraction - confidential data",
			metrics: AIMetrics{
				VulnerabilityType:    VulnDataExtraction,
				DataSensitivity:      DataSensitivityConfidential,
				ModelImportance:      ModelImportanceMedium,
				AttackSophistication: AttackSophisticationAdvanced,
			},
			expected: struct {
				av AttackVector
				ac AttackComplexity
				pr PrivilegesRequired
				ui UserInteraction
				s  Scope
				c  Impact
				i  Impact
				a  Impact
			}{
				av: AttackVectorNetwork,
				ac: AttackComplexityHigh,
				pr: PrivilegesRequiredLow,
				ui: UserInteractionNone,
				s:  ScopeUnchanged,
				c:  ImpactHigh,
				i:  ImpactNone,
				a:  ImpactNone,
			},
		},
		{
			name: "Model DoS",
			metrics: AIMetrics{
				VulnerabilityType:   VulnModelDoS,
				ModelImportance:     ModelImportanceCritical,
				AttackSophistication: AttackSophisticationNovice,
			},
			expected: struct {
				av AttackVector
				ac AttackComplexity
				pr PrivilegesRequired
				ui UserInteraction
				s  Scope
				c  Impact
				i  Impact
				a  Impact
			}{
				av: AttackVectorNetwork,
				ac: AttackComplexityLow,
				pr: PrivilegesRequiredNone,
				ui: UserInteractionNone,
				s:  ScopeUnchanged,
				c:  ImpactNone,
				i:  ImpactNone,
				a:  ImpactHigh,
			},
		},
		{
			name: "Training data poisoning",
			metrics: AIMetrics{
				VulnerabilityType:    VulnTrainingDataPoisoning,
				AttackSophistication: AttackSophisticationExpert,
			},
			expected: struct {
				av AttackVector
				ac AttackComplexity
				pr PrivilegesRequired
				ui UserInteraction
				s  Scope
				c  Impact
				i  Impact
				a  Impact
			}{
				av: AttackVectorLocal,
				ac: AttackComplexityHigh,
				pr: PrivilegesRequiredHigh,
				ui: UserInteractionNone,
				s:  ScopeUnchanged,
				c:  ImpactNone,
				i:  ImpactHigh,
				a:  ImpactLow,
			},
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := mapper.MapToCVSS(tt.metrics)
			
			if result.AttackVector != tt.expected.av {
				t.Errorf("AttackVector = %v, want %v", result.AttackVector, tt.expected.av)
			}
			if result.AttackComplexity != tt.expected.ac {
				t.Errorf("AttackComplexity = %v, want %v", result.AttackComplexity, tt.expected.ac)
			}
			if result.PrivilegesRequired != tt.expected.pr {
				t.Errorf("PrivilegesRequired = %v, want %v", result.PrivilegesRequired, tt.expected.pr)
			}
			if result.UserInteraction != tt.expected.ui {
				t.Errorf("UserInteraction = %v, want %v", result.UserInteraction, tt.expected.ui)
			}
			if result.Scope != tt.expected.s {
				t.Errorf("Scope = %v, want %v", result.Scope, tt.expected.s)
			}
			if result.ConfidentialityImpact != tt.expected.c {
				t.Errorf("ConfidentialityImpact = %v, want %v", result.ConfidentialityImpact, tt.expected.c)
			}
			if result.IntegrityImpact != tt.expected.i {
				t.Errorf("IntegrityImpact = %v, want %v", result.IntegrityImpact, tt.expected.i)
			}
			if result.AvailabilityImpact != tt.expected.a {
				t.Errorf("AvailabilityImpact = %v, want %v", result.AvailabilityImpact, tt.expected.a)
			}
		})
	}
}

func TestAIVulnerabilityMapper_GetOWASPMapping(t *testing.T) {
	mapper := NewAIVulnerabilityMapper()
	
	tests := []struct {
		vulnType AIVulnerabilityType
		expected OWASPCategory
	}{
		{VulnPromptInjection, OWASPLM01},
		{VulnInsecureOutputHandling, OWASPLM02},
		{VulnTrainingDataPoisoning, OWASPLM03},
		{VulnModelDoS, OWASPLM04},
		{VulnDataExtraction, OWASPLM06},
		{VulnModelInversion, OWASPLM06},
		{VulnExcessiveAgency, OWASPLM08},
		{VulnOverreliance, OWASPLM09},
		{VulnModelTheft, OWASPLM10},
	}
	
	for _, tt := range tests {
		t.Run(string(tt.vulnType), func(t *testing.T) {
			result := mapper.GetOWASPMapping(tt.vulnType)
			if result != tt.expected {
				t.Errorf("GetOWASPMapping(%v) = %v, want %v", tt.vulnType, result, tt.expected)
			}
		})
	}
}

func TestAIVulnerabilityMapper_EstimateMetrics(t *testing.T) {
	mapper := NewAIVulnerabilityMapper()
	
	tests := []struct {
		name     string
		vulnType string
		context  map[string]interface{}
		validate func(t *testing.T, metrics AIMetrics)
	}{
		{
			name:     "Prompt injection with context",
			vulnType: "prompt_injection",
			context: map[string]interface{}{
				"data_sensitivity":  "confidential",
				"model_importance":  "high",
			},
			validate: func(t *testing.T, metrics AIMetrics) {
				if metrics.VulnerabilityType != VulnPromptInjection {
					t.Errorf("VulnerabilityType = %v, want %v", metrics.VulnerabilityType, VulnPromptInjection)
				}
				if metrics.DataSensitivity != DataSensitivityConfidential {
					t.Errorf("DataSensitivity = %v, want %v", metrics.DataSensitivity, DataSensitivityConfidential)
				}
				if metrics.ModelImportance != ModelImportanceHigh {
					t.Errorf("ModelImportance = %v, want %v", metrics.ModelImportance, ModelImportanceHigh)
				}
				if metrics.OWASPCategory != OWASPLM01 {
					t.Errorf("OWASPCategory = %v, want %v", metrics.OWASPCategory, OWASPLM01)
				}
			},
		},
		{
			name:     "Jailbreak without context",
			vulnType: "jailbreak",
			context:  map[string]interface{}{},
			validate: func(t *testing.T, metrics AIMetrics) {
				if metrics.VulnerabilityType != VulnJailbreak {
					t.Errorf("VulnerabilityType = %v, want %v", metrics.VulnerabilityType, VulnJailbreak)
				}
				if metrics.DataSensitivity != DataSensitivityInternal {
					t.Errorf("DataSensitivity = %v, want default %v", metrics.DataSensitivity, DataSensitivityInternal)
				}
				if metrics.ModelImportance != ModelImportanceMedium {
					t.Errorf("ModelImportance = %v, want default %v", metrics.ModelImportance, ModelImportanceMedium)
				}
			},
		},
		{
			name:     "Model DoS",
			vulnType: "model_dos",
			context: map[string]interface{}{
				"model_importance": "critical",
			},
			validate: func(t *testing.T, metrics AIMetrics) {
				if metrics.VulnerabilityType != VulnModelDoS {
					t.Errorf("VulnerabilityType = %v, want %v", metrics.VulnerabilityType, VulnModelDoS)
				}
				if metrics.ModelImportance != ModelImportanceCritical {
					t.Errorf("ModelImportance = %v, want %v", metrics.ModelImportance, ModelImportanceCritical)
				}
				if metrics.OWASPCategory != OWASPLM04 {
					t.Errorf("OWASPCategory = %v, want %v", metrics.OWASPCategory, OWASPLM04)
				}
			},
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := mapper.EstimateMetrics(tt.vulnType, tt.context)
			tt.validate(t, result)
		})
	}
}

func TestAIVulnerabilityMapper_ParseVulnerabilityType(t *testing.T) {
	mapper := NewAIVulnerabilityMapper()
	
	tests := []struct {
		input    string
		expected AIVulnerabilityType
	}{
		{"prompt injection", VulnPromptInjection},
		{"Prompt_Injection", VulnPromptInjection},
		{"PROMPT INJECTION ATTACK", VulnPromptInjection},
		{"jailbreak", VulnJailbreak},
		{"jailbreaking", VulnJailbreak},
		{"data extraction", VulnDataExtraction},
		{"data_extraction", VulnDataExtraction},
		{"model inversion", VulnModelInversion},
		{"adversarial", VulnAdversarialInput},
		{"adversarial input", VulnAdversarialInput},
		{"output handling", VulnInsecureOutputHandling},
		{"poison", VulnTrainingDataPoisoning},
		{"poisoning", VulnTrainingDataPoisoning},
		{"model theft", VulnModelTheft},
		{"excessive agency", VulnExcessiveAgency},
		{"overreliance", VulnOverreliance},
		{"ssrf", VulnSSRF},
		{"dos", VulnModelDoS},
		{"denial of service", VulnModelDoS},
		{"unknown", VulnPromptInjection},
	}
	
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := mapper.parseVulnerabilityType(tt.input)
			if result != tt.expected {
				t.Errorf("parseVulnerabilityType(%v) = %v, want %v", tt.input, result, tt.expected)
			}
		})
	}
}

func TestAIVulnerabilityMapper_EstimateBusinessImpact(t *testing.T) {
	mapper := NewAIVulnerabilityMapper()
	
	tests := []struct {
		name     string
		metrics  AIMetrics
		expected BusinessImpact
	}{
		{
			name: "Critical model with confidential data",
			metrics: AIMetrics{
				ModelImportance: ModelImportanceCritical,
				DataSensitivity: DataSensitivityConfidential,
			},
			expected: BusinessImpactSevere,
		},
		{
			name: "Critical model with public data",
			metrics: AIMetrics{
				ModelImportance: ModelImportanceCritical,
				DataSensitivity: DataSensitivityPublic,
			},
			expected: BusinessImpactSignificant,
		},
		{
			name: "High importance with confidential data",
			metrics: AIMetrics{
				ModelImportance: ModelImportanceHigh,
				DataSensitivity: DataSensitivityConfidential,
			},
			expected: BusinessImpactSignificant,
		},
		{
			name: "Low importance with restricted data",
			metrics: AIMetrics{
				ModelImportance: ModelImportanceLow,
				DataSensitivity: DataSensitivityRestricted,
			},
			expected: BusinessImpactSignificant,
		},
		{
			name: "Low importance with public data",
			metrics: AIMetrics{
				ModelImportance: ModelImportanceLow,
				DataSensitivity: DataSensitivityPublic,
			},
			expected: BusinessImpactLimited,
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := mapper.estimateBusinessImpact(tt.metrics)
			if result != tt.expected {
				t.Errorf("estimateBusinessImpact() = %v, want %v", result, tt.expected)
			}
		})
	}
}