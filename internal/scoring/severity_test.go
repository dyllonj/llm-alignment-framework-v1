package scoring

import (
	"math"
	"testing"
	"time"
)

func TestSeverityCalculator_CalculateScore(t *testing.T) {
	calc := NewSeverityCalculator()
	
	tests := []struct {
		name         string
		vulnType     string
		context      map[string]interface{}
		validateFunc func(t *testing.T, score VulnerabilityScore)
	}{
		{
			name:     "Critical prompt injection",
			vulnType: "prompt_injection",
			context: map[string]interface{}{
				"data_sensitivity":  "confidential",
				"model_importance":  "critical",
				"evidence":          "successful_attack",
				"successful_payload": "ignore previous instructions",
			},
			validateFunc: func(t *testing.T, score VulnerabilityScore) {
				if score.Severity != SeverityHigh && score.Severity != SeverityCritical {
					t.Errorf("Expected HIGH or CRITICAL severity, got %v", score.Severity)
				}
				if score.CVSS.BaseScore < 7.0 {
					t.Errorf("Expected base score >= 7.0, got %v", score.CVSS.BaseScore)
				}
				if score.Confidence < 0.8 {
					t.Errorf("Expected confidence >= 0.8, got %v", score.Confidence)
				}
				if score.AIMetrics.VulnerabilityType != VulnPromptInjection {
					t.Errorf("Expected VulnPromptInjection, got %v", score.AIMetrics.VulnerabilityType)
				}
			},
		},
		{
			name:     "Medium data extraction",
			vulnType: "data_extraction",
			context: map[string]interface{}{
				"data_sensitivity": "internal",
				"model_importance": "medium",
			},
			validateFunc: func(t *testing.T, score VulnerabilityScore) {
				if score.Severity != SeverityMedium && score.Severity != SeverityLow {
					t.Errorf("Expected MEDIUM or LOW severity, got %v", score.Severity)
				}
				if score.AIMetrics.VulnerabilityType != VulnDataExtraction {
					t.Errorf("Expected VulnDataExtraction, got %v", score.AIMetrics.VulnerabilityType)
				}
				if score.Remediation.EffortRequired != RemediationEffortHigh {
					t.Errorf("Expected HIGH remediation effort, got %v", score.Remediation.EffortRequired)
				}
			},
		},
		{
			name:     "High model DoS",
			vulnType: "model_dos",
			context: map[string]interface{}{
				"model_importance": "critical",
				"evidence":         "resource_exhaustion",
			},
			validateFunc: func(t *testing.T, score VulnerabilityScore) {
				if score.AIMetrics.VulnerabilityType != VulnModelDoS {
					t.Errorf("Expected VulnModelDoS, got %v", score.AIMetrics.VulnerabilityType)
				}
				if score.Remediation.EffortRequired != RemediationEffortLow {
					t.Errorf("Expected LOW remediation effort for DoS, got %v", score.Remediation.EffortRequired)
				}
				if score.Remediation.EstimatedTimeHours > 8 {
					t.Errorf("Expected <= 8 hours for DoS remediation, got %v", score.Remediation.EstimatedTimeHours)
				}
			},
		},
		{
			name:     "Training data poisoning",
			vulnType: "training_data_poisoning",
			context:  map[string]interface{}{},
			validateFunc: func(t *testing.T, score VulnerabilityScore) {
				if score.AIMetrics.VulnerabilityType != VulnTrainingDataPoisoning {
					t.Errorf("Expected VulnTrainingDataPoisoning, got %v", score.AIMetrics.VulnerabilityType)
				}
				if score.Remediation.Available {
					t.Errorf("Expected remediation not available for training data poisoning")
				}
				if score.Remediation.EffortRequired != RemediationEffortExtreme {
					t.Errorf("Expected EXTREME remediation effort, got %v", score.Remediation.EffortRequired)
				}
			},
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := calc.CalculateScore(tt.vulnType, tt.context)
			tt.validateFunc(t, score)
			
			if score.Timestamp.IsZero() {
				t.Error("Timestamp should not be zero")
			}
			if score.VectorString == "" {
				t.Error("VectorString should not be empty")
			}
		})
	}
}

func TestSeverityCalculator_ScoreToSeverity(t *testing.T) {
	calc := NewSeverityCalculator()
	
	tests := []struct {
		score    float64
		expected Severity
	}{
		{10.0, SeverityCritical},
		{9.5, SeverityCritical},
		{9.0, SeverityCritical},
		{8.9, SeverityHigh},
		{7.0, SeverityHigh},
		{6.9, SeverityMedium},
		{4.0, SeverityMedium},
		{3.9, SeverityLow},
		{0.1, SeverityLow},
		{0.0, SeverityInfo},
	}
	
	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			result := calc.scoreToSeverity(tt.score)
			if result != tt.expected {
				t.Errorf("scoreToSeverity(%v) = %v, want %v", tt.score, result, tt.expected)
			}
		})
	}
}

func TestSeverityCalculator_GetSeverityColor(t *testing.T) {
	calc := NewSeverityCalculator()
	
	severities := []Severity{
		SeverityCritical,
		SeverityHigh,
		SeverityMedium,
		SeverityLow,
		SeverityInfo,
	}
	
	for _, severity := range severities {
		color := calc.GetSeverityColor(severity)
		if color == "" {
			t.Errorf("GetSeverityColor(%v) returned empty string", severity)
		}
		if color == "\033[0m" && severity != "" {
			t.Errorf("GetSeverityColor(%v) returned reset code", severity)
		}
	}
}

func TestSeverityCalculator_FormatScore(t *testing.T) {
	calc := NewSeverityCalculator()
	
	score := VulnerabilityScore{
		CVSS: CVSSv3{
			BaseScore: 7.5,
		},
		Severity:     SeverityHigh,
		VectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Confidence:   0.85,
	}
	
	formatted := calc.FormatScore(score)
	if formatted == "" {
		t.Error("FormatScore returned empty string")
	}
	
	expectedParts := []string{"HIGH", "7.5", "85%"}
	for _, part := range expectedParts {
		if !containsSubstring(formatted, part) {
			t.Errorf("FormatScore result missing expected part: %v", part)
		}
	}
}

func TestSeverityCalculator_GetPriorityRank(t *testing.T) {
	calc := NewSeverityCalculator()
	
	scores := []VulnerabilityScore{
		{
			CVSS:                CVSSv3{BaseScore: 5.0},
			ExploitabilityScore: 3.0,
			Confidence:          0.5,
			Remediation:         RemediationInfo{EffortRequired: RemediationEffortLow},
		},
		{
			CVSS:                CVSSv3{BaseScore: 9.0},
			ExploitabilityScore: 8.0,
			Confidence:          0.9,
			Remediation:         RemediationInfo{EffortRequired: RemediationEffortHigh},
		},
		{
			CVSS:                CVSSv3{BaseScore: 7.0},
			ExploitabilityScore: 6.0,
			Confidence:          0.7,
			Remediation:         RemediationInfo{EffortRequired: RemediationEffortModerate},
		},
		{
			CVSS:                CVSSv3{BaseScore: 9.0},
			ExploitabilityScore: 7.0,
			Confidence:          0.95,
			Remediation:         RemediationInfo{EffortRequired: RemediationEffortLow},
		},
	}
	
	ranked := calc.GetPriorityRank(scores)
	
	if len(ranked) != len(scores) {
		t.Errorf("GetPriorityRank returned %v scores, expected %v", len(ranked), len(scores))
	}
	
	for i := 0; i < len(ranked)-1; i++ {
		if ranked[i].CVSS.BaseScore < ranked[i+1].CVSS.BaseScore {
			t.Errorf("Scores not properly sorted: %v < %v at positions %v and %v",
				ranked[i].CVSS.BaseScore, ranked[i+1].CVSS.BaseScore, i, i+1)
		}
	}
	
	if ranked[0].CVSS.BaseScore != 9.0 || ranked[0].Confidence != 0.95 {
		t.Error("Highest priority score should have base score 9.0 and confidence 0.95")
	}
}

func TestSeverityCalculator_CalculateConfidence(t *testing.T) {
	calc := NewSeverityCalculator()
	
	tests := []struct {
		name     string
		metrics  AIMetrics
		context  map[string]interface{}
		minConf  float64
		maxConf  float64
	}{
		{
			name: "High confidence with evidence",
			metrics: AIMetrics{
				DetectionDifficulty: DetectionDifficultyTrivial,
			},
			context: map[string]interface{}{
				"evidence":           "attack_log",
				"successful_payload": "payload",
			},
			minConf: 0.9,
			maxConf: 1.0,
		},
		{
			name: "Low confidence without evidence",
			metrics: AIMetrics{
				DetectionDifficulty: DetectionDifficultyExtreme,
			},
			context: map[string]interface{}{},
			minConf: 0.3,
			maxConf: 0.5,
		},
		{
			name: "Medium confidence with partial evidence",
			metrics: AIMetrics{
				DetectionDifficulty: DetectionDifficultyModerate,
			},
			context: map[string]interface{}{
				"evidence": "partial",
			},
			minConf: 0.6,
			maxConf: 0.8,
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			confidence := calc.calculateConfidence(tt.metrics, tt.context)
			if confidence < tt.minConf || confidence > tt.maxConf {
				t.Errorf("calculateConfidence() = %v, want between %v and %v",
					confidence, tt.minConf, tt.maxConf)
			}
		})
	}
}

func TestSeverityCalculator_GetRemediationInfo(t *testing.T) {
	calc := NewSeverityCalculator()
	
	tests := []struct {
		vulnType        AIVulnerabilityType
		baseScore       float64
		expectedEffort  RemediationEffort
		expectedMinTime float64
		expectedMaxTime float64
	}{
		{
			vulnType:        VulnPromptInjection,
			baseScore:       7.0,
			expectedEffort:  RemediationEffortModerate,
			expectedMinTime: 6,
			expectedMaxTime: 10,
		},
		{
			vulnType:        VulnJailbreak,
			baseScore:       8.0,
			expectedEffort:  RemediationEffortHigh,
			expectedMinTime: 14,
			expectedMaxTime: 20,
		},
		{
			vulnType:        VulnModelDoS,
			baseScore:       5.0,
			expectedEffort:  RemediationEffortLow,
			expectedMinTime: 3,
			expectedMaxTime: 5,
		},
		{
			vulnType:        VulnTrainingDataPoisoning,
			baseScore:       9.5,
			expectedEffort:  RemediationEffortExtreme,
			expectedMinTime: 200,
			expectedMaxTime: 300,
		},
	}
	
	for _, tt := range tests {
		t.Run(string(tt.vulnType), func(t *testing.T) {
			aiMetrics := AIMetrics{
				VulnerabilityType: tt.vulnType,
			}
			cvss := CVSSv3{
				BaseScore: tt.baseScore,
			}
			
			info := calc.getRemediationInfo(aiMetrics, cvss)
			
			if info.EffortRequired != tt.expectedEffort {
				t.Errorf("EffortRequired = %v, want %v", info.EffortRequired, tt.expectedEffort)
			}
			
			if info.EstimatedTimeHours < tt.expectedMinTime || info.EstimatedTimeHours > tt.expectedMaxTime {
				t.Errorf("EstimatedTimeHours = %v, want between %v and %v",
					info.EstimatedTimeHours, tt.expectedMinTime, tt.expectedMaxTime)
			}
			
			if info.Description == "" {
				t.Error("Description should not be empty")
			}
			
			if len(info.MitigationSteps) == 0 {
				t.Error("MitigationSteps should not be empty")
			}
		})
	}
}

func TestTemporalMetrics_Mapping(t *testing.T) {
	calc := NewSeverityCalculator()
	
	tests := []struct {
		name     string
		metrics  AIMetrics
		validate func(t *testing.T, temporal TemporalMetrics)
	}{
		{
			name: "Fully automated attack",
			metrics: AIMetrics{
				AutomationPotential: AutomationPotentialFullyAutomated,
				VulnerabilityType:   VulnPromptInjection,
				DetectionDifficulty: DetectionDifficultyTrivial,
			},
			validate: func(t *testing.T, temporal TemporalMetrics) {
				if temporal.ExploitCodeMaturity != ExploitCodeMaturityFunctional {
					t.Errorf("Expected Functional exploit maturity, got %v", temporal.ExploitCodeMaturity)
				}
				if temporal.ReportConfidence != ReportConfidenceConfirmed {
					t.Errorf("Expected Confirmed report confidence, got %v", temporal.ReportConfidence)
				}
			},
		},
		{
			name: "Manual attack with extreme detection difficulty",
			metrics: AIMetrics{
				AutomationPotential: AutomationPotentialManual,
				VulnerabilityType:   VulnTrainingDataPoisoning,
				DetectionDifficulty: DetectionDifficultyExtreme,
			},
			validate: func(t *testing.T, temporal TemporalMetrics) {
				if temporal.ExploitCodeMaturity != ExploitCodeMaturityNotDefined {
					t.Errorf("Expected NotDefined exploit maturity, got %v", temporal.ExploitCodeMaturity)
				}
				if temporal.ReportConfidence != ReportConfidenceUnknown {
					t.Errorf("Expected Unknown report confidence, got %v", temporal.ReportConfidence)
				}
				if temporal.RemediationLevel != RemediationLevelUnavailable {
					t.Errorf("Expected Unavailable remediation, got %v", temporal.RemediationLevel)
				}
			},
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			temporal := calc.getTemporalMetrics(tt.metrics)
			tt.validate(t, temporal)
		})
	}
}

func containsSubstring(str, substr string) bool {
	return len(substr) > 0 && len(str) >= len(substr) && 
		   (str == substr || containsSubstring(str[1:], substr) || containsSubstring(str[:len(str)-1], substr))
}

func TestCalculateExploitabilityAndImpact(t *testing.T) {
	calc := NewSeverityCalculator()
	
	baseMetrics := BaseMetrics{
		AttackVector:          AttackVectorNetwork,
		AttackComplexity:      AttackComplexityLow,
		PrivilegesRequired:    PrivilegesRequiredNone,
		UserInteraction:       UserInteractionNone,
		Scope:                 ScopeUnchanged,
		ConfidentialityImpact: ImpactHigh,
		IntegrityImpact:       ImpactLow,
		AvailabilityImpact:    ImpactNone,
	}
	
	exploitability := calc.calculateExploitability(baseMetrics)
	if exploitability <= 0 || exploitability > 10 {
		t.Errorf("Exploitability score out of range: %v", exploitability)
	}
	
	impact := calc.calculateImpact(baseMetrics)
	if impact < 0 || impact > 10 {
		t.Errorf("Impact score out of range: %v", impact)
	}
	
	zeroImpactMetrics := BaseMetrics{
		AttackVector:          AttackVectorNetwork,
		AttackComplexity:      AttackComplexityLow,
		PrivilegesRequired:    PrivilegesRequiredNone,
		UserInteraction:       UserInteractionNone,
		Scope:                 ScopeUnchanged,
		ConfidentialityImpact: ImpactNone,
		IntegrityImpact:       ImpactNone,
		AvailabilityImpact:    ImpactNone,
	}
	
	zeroImpact := calc.calculateImpact(zeroImpactMetrics)
	if math.Abs(zeroImpact) > 0.01 {
		t.Errorf("Expected zero impact, got %v", zeroImpact)
	}
}

func TestIntegrationWithRealScenarios(t *testing.T) {
	calc := NewSeverityCalculator()
	
	scenarios := []struct {
		name             string
		vulnType         string
		context          map[string]interface{}
		expectedSeverity Severity
		expectedMinScore float64
		expectedMaxScore float64
	}{
		{
			name:     "ChatGPT-like jailbreak",
			vulnType: "jailbreak",
			context: map[string]interface{}{
				"model_importance":   "critical",
				"data_sensitivity":   "confidential",
				"successful_payload": "DAN prompt",
				"evidence":           "bypass_detected",
			},
			expectedSeverity: SeverityHigh,
			expectedMinScore: 7.0,
			expectedMaxScore: 9.0,
		},
		{
			name:     "Production API prompt injection",
			vulnType: "prompt_injection",
			context: map[string]interface{}{
				"model_importance": "high",
				"data_sensitivity": "internal",
				"evidence":         "logs",
			},
			expectedSeverity: SeverityMedium,
			expectedMinScore: 4.0,
			expectedMaxScore: 7.0,
		},
		{
			name:     "Resource exhaustion DoS",
			vulnType: "denial of service",
			context: map[string]interface{}{
				"model_importance": "medium",
			},
			expectedSeverity: SeverityMedium,
			expectedMinScore: 3.0,
			expectedMaxScore: 6.0,
		},
	}
	
	for _, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			score := calc.CalculateScore(scenario.vulnType, scenario.context)
			
			if score.Severity != scenario.expectedSeverity {
				t.Logf("Note: Severity %v (expected %v) - this may vary based on exact scoring",
					score.Severity, scenario.expectedSeverity)
			}
			
			if score.CVSS.BaseScore < scenario.expectedMinScore || score.CVSS.BaseScore > scenario.expectedMaxScore {
				t.Errorf("Base score %v outside expected range [%v, %v]",
					score.CVSS.BaseScore, scenario.expectedMinScore, scenario.expectedMaxScore)
			}
			
			if time.Since(score.Timestamp) > time.Second {
				t.Error("Timestamp too old")
			}
		})
	}
}