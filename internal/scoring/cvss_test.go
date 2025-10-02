package scoring

import (
	"math"
	"testing"
)

func TestCVSSCalculator_CalculateBase(t *testing.T) {
	calc := NewCalculator()
	
	tests := []struct {
		name     string
		metrics  BaseMetrics
		expected float64
	}{
		{
			name: "Critical vulnerability - network attack, no privileges",
			metrics: BaseMetrics{
				AttackVector:          AttackVectorNetwork,
				AttackComplexity:      AttackComplexityLow,
				PrivilegesRequired:    PrivilegesRequiredNone,
				UserInteraction:       UserInteractionNone,
				Scope:                 ScopeChanged,
				ConfidentialityImpact: ImpactHigh,
				IntegrityImpact:       ImpactHigh,
				AvailabilityImpact:    ImpactHigh,
			},
			expected: 10.0,
		},
		{
			name: "High vulnerability - network attack with user interaction",
			metrics: BaseMetrics{
				AttackVector:          AttackVectorNetwork,
				AttackComplexity:      AttackComplexityLow,
				PrivilegesRequired:    PrivilegesRequiredNone,
				UserInteraction:       UserInteractionRequired,
				Scope:                 ScopeUnchanged,
				ConfidentialityImpact: ImpactHigh,
				IntegrityImpact:       ImpactLow,
				AvailabilityImpact:    ImpactNone,
			},
			expected: 7.1,
		},
		{
			name: "Medium vulnerability - local attack",
			metrics: BaseMetrics{
				AttackVector:          AttackVectorLocal,
				AttackComplexity:      AttackComplexityLow,
				PrivilegesRequired:    PrivilegesRequiredLow,
				UserInteraction:       UserInteractionNone,
				Scope:                 ScopeUnchanged,
				ConfidentialityImpact: ImpactLow,
				IntegrityImpact:       ImpactLow,
				AvailabilityImpact:    ImpactNone,
			},
			expected: 4.4,
		},
		{
			name: "Low vulnerability - physical attack required",
			metrics: BaseMetrics{
				AttackVector:          AttackVectorPhysical,
				AttackComplexity:      AttackComplexityHigh,
				PrivilegesRequired:    PrivilegesRequiredHigh,
				UserInteraction:       UserInteractionRequired,
				Scope:                 ScopeUnchanged,
				ConfidentialityImpact: ImpactLow,
				IntegrityImpact:       ImpactNone,
				AvailabilityImpact:    ImpactNone,
			},
			expected: 1.0,
		},
		{
			name: "No impact",
			metrics: BaseMetrics{
				AttackVector:          AttackVectorNetwork,
				AttackComplexity:      AttackComplexityLow,
				PrivilegesRequired:    PrivilegesRequiredNone,
				UserInteraction:       UserInteractionNone,
				Scope:                 ScopeUnchanged,
				ConfidentialityImpact: ImpactNone,
				IntegrityImpact:       ImpactNone,
				AvailabilityImpact:    ImpactNone,
			},
			expected: 0.0,
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calc.CalculateBase(tt.metrics)
			if math.Abs(result-tt.expected) > 0.1 {
				t.Errorf("CalculateBase() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestCVSSCalculator_VectorString(t *testing.T) {
	calc := NewCalculator()
	
	cvss := CVSSv3{
		BaseMetrics: BaseMetrics{
			AttackVector:          AttackVectorNetwork,
			AttackComplexity:      AttackComplexityLow,
			PrivilegesRequired:    PrivilegesRequiredNone,
			UserInteraction:       UserInteractionRequired,
			Scope:                 ScopeChanged,
			ConfidentialityImpact: ImpactHigh,
			IntegrityImpact:       ImpactLow,
			AvailabilityImpact:    ImpactNone,
		},
	}
	
	expected := "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"
	result := calc.VectorString(cvss)
	
	if result != expected {
		t.Errorf("VectorString() = %v, want %v", result, expected)
	}
}

func TestCVSSCalculator_CalculateTemporal(t *testing.T) {
	calc := NewCalculator()
	baseScore := 7.5
	
	tests := []struct {
		name     string
		metrics  TemporalMetrics
		expected float64
	}{
		{
			name: "All temporal factors defined",
			metrics: TemporalMetrics{
				ExploitCodeMaturity: ExploitCodeMaturityFunctional,
				RemediationLevel:    RemediationLevelWorkaround,
				ReportConfidence:    ReportConfidenceConfirmed,
			},
			expected: 7.3,
		},
		{
			name: "No temporal factors defined",
			metrics: TemporalMetrics{
				ExploitCodeMaturity: ExploitCodeMaturityNotDefined,
				RemediationLevel:    RemediationLevelNotDefined,
				ReportConfidence:    ReportConfidenceNotDefined,
			},
			expected: 7.5,
		},
		{
			name: "Proof of concept available",
			metrics: TemporalMetrics{
				ExploitCodeMaturity: ExploitCodeMaturityProofOfConcept,
				RemediationLevel:    RemediationLevelTemporaryFix,
				ReportConfidence:    ReportConfidenceReasonable,
			},
			expected: 6.9,
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calc.CalculateTemporal(baseScore, tt.metrics)
			if math.Abs(result-tt.expected) > 0.1 {
				t.Errorf("CalculateTemporal() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestAttackVector_Score(t *testing.T) {
	tests := []struct {
		av       AttackVector
		expected float64
	}{
		{AttackVectorNetwork, 0.85},
		{AttackVectorAdjacent, 0.62},
		{AttackVectorLocal, 0.55},
		{AttackVectorPhysical, 0.2},
	}
	
	for _, tt := range tests {
		t.Run(attackVectorToString(tt.av), func(t *testing.T) {
			if score := tt.av.Score(); score != tt.expected {
				t.Errorf("Score() = %v, want %v", score, tt.expected)
			}
		})
	}
}

func TestPrivilegesRequired_Score(t *testing.T) {
	tests := []struct {
		pr           PrivilegesRequired
		scopeChanged bool
		expected     float64
	}{
		{PrivilegesRequiredNone, false, 0.85},
		{PrivilegesRequiredNone, true, 0.85},
		{PrivilegesRequiredLow, false, 0.62},
		{PrivilegesRequiredLow, true, 0.68},
		{PrivilegesRequiredHigh, false, 0.27},
		{PrivilegesRequiredHigh, true, 0.50},
	}
	
	for _, tt := range tests {
		t.Run(privilegesRequiredToString(tt.pr), func(t *testing.T) {
			if score := tt.pr.Score(tt.scopeChanged); score != tt.expected {
				t.Errorf("Score(scopeChanged=%v) = %v, want %v", tt.scopeChanged, score, tt.expected)
			}
		})
	}
}

func TestRoundUp(t *testing.T) {
	tests := []struct {
		input    float64
		expected float64
	}{
		{7.14, 7.2},
		{7.15, 7.2},
		{7.11, 7.2},
		{0.0, 0.0},
		{10.0, 10.0},
		{5.95, 6.0},
	}
	
	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			if result := roundUp(tt.input); result != tt.expected {
				t.Errorf("roundUp(%v) = %v, want %v", tt.input, result, tt.expected)
			}
		})
	}
}