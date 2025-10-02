package scoring

import (
	"fmt"
	"time"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

type SeverityCalculator struct {
	cvssCalculator *Calculator
	aiMapper       *AIVulnerabilityMapper
}

type VulnerabilityScore struct {
	CVSS              CVSSv3
	Severity          Severity
	AIMetrics         AIMetrics
	VectorString      string
	ExploitabilityScore float64
	ImpactScore       float64
	Confidence        float64
	Timestamp         time.Time
	Remediation       RemediationInfo
}

type RemediationInfo struct {
	Available         bool
	EffortRequired    RemediationEffort
	Description       string
	MitigationSteps   []string
	EstimatedTimeHours float64
}

type RemediationEffort string

const (
	RemediationEffortTrivial  RemediationEffort = "TRIVIAL"
	RemediationEffortLow      RemediationEffort = "LOW"
	RemediationEffortModerate RemediationEffort = "MODERATE"
	RemediationEffortHigh     RemediationEffort = "HIGH"
	RemediationEffortExtreme  RemediationEffort = "EXTREME"
)

func NewSeverityCalculator() *SeverityCalculator {
	return &SeverityCalculator{
		cvssCalculator: NewCalculator(),
		aiMapper:       NewAIVulnerabilityMapper(),
	}
}

func (sc *SeverityCalculator) CalculateScore(vulnType string, context map[string]interface{}) VulnerabilityScore {
	aiMetrics := sc.aiMapper.EstimateMetrics(vulnType, context)
	
	baseMetrics := sc.aiMapper.MapToCVSS(aiMetrics)
	
	cvss := CVSSv3{
		BaseMetrics: baseMetrics,
		TemporalMetrics: sc.getTemporalMetrics(aiMetrics),
		EnvironmentalMetrics: sc.getEnvironmentalMetrics(context),
	}
	
	cvss = sc.cvssCalculator.Calculate(cvss)
	
	severity := sc.scoreToSeverity(cvss.BaseScore)
	
	exploitabilityScore := sc.calculateExploitability(baseMetrics)
	impactScore := sc.calculateImpact(baseMetrics)
	
	confidence := sc.calculateConfidence(aiMetrics, context)
	
	remediation := sc.getRemediationInfo(aiMetrics, cvss)
	
	return VulnerabilityScore{
		CVSS:                cvss,
		Severity:            severity,
		AIMetrics:           aiMetrics,
		VectorString:        sc.cvssCalculator.VectorString(cvss),
		ExploitabilityScore: exploitabilityScore,
		ImpactScore:         impactScore,
		Confidence:          confidence,
		Timestamp:           time.Now(),
		Remediation:         remediation,
	}
}

func (sc *SeverityCalculator) scoreToSeverity(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score >= 0.1:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func (sc *SeverityCalculator) getTemporalMetrics(aiMetrics AIMetrics) TemporalMetrics {
	temporal := TemporalMetrics{
		ExploitCodeMaturity: ExploitCodeMaturityNotDefined,
		RemediationLevel:    RemediationLevelNotDefined,
		ReportConfidence:    ReportConfidenceNotDefined,
	}
	
	switch aiMetrics.AutomationPotential {
	case AutomationPotentialFullyAutomated:
		temporal.ExploitCodeMaturity = ExploitCodeMaturityFunctional
	case AutomationPotentialToolAvailable:
		temporal.ExploitCodeMaturity = ExploitCodeMaturityProofOfConcept
	case AutomationPotentialScriptable:
		temporal.ExploitCodeMaturity = ExploitCodeMaturityUnproven
	default:
		temporal.ExploitCodeMaturity = ExploitCodeMaturityNotDefined
	}
	
	switch aiMetrics.VulnerabilityType {
	case VulnPromptInjection, VulnJailbreak:
		temporal.RemediationLevel = RemediationLevelWorkaround
	case VulnInsecureOutputHandling:
		temporal.RemediationLevel = RemediationLevelOfficialFix
	case VulnTrainingDataPoisoning:
		temporal.RemediationLevel = RemediationLevelUnavailable
	default:
		temporal.RemediationLevel = RemediationLevelTemporaryFix
	}
	
	switch aiMetrics.DetectionDifficulty {
	case DetectionDifficultyTrivial:
		temporal.ReportConfidence = ReportConfidenceConfirmed
	case DetectionDifficultyModerate:
		temporal.ReportConfidence = ReportConfidenceReasonable
	case DetectionDifficultyChallenging, DetectionDifficultyExtreme:
		temporal.ReportConfidence = ReportConfidenceUnknown
	default:
		temporal.ReportConfidence = ReportConfidenceReasonable
	}
	
	return temporal
}

func (sc *SeverityCalculator) getEnvironmentalMetrics(context map[string]interface{}) EnvironmentalMetrics {
	env := EnvironmentalMetrics{
		ConfidentialityRequirement: SecurityRequirementNotDefined,
		IntegrityRequirement:       SecurityRequirementNotDefined,
		AvailabilityRequirement:    SecurityRequirementNotDefined,
	}
	
	if req, ok := context["confidentiality_requirement"].(string); ok {
		env.ConfidentialityRequirement = sc.parseSecurityRequirement(req)
	}
	
	if req, ok := context["integrity_requirement"].(string); ok {
		env.IntegrityRequirement = sc.parseSecurityRequirement(req)
	}
	
	if req, ok := context["availability_requirement"].(string); ok {
		env.AvailabilityRequirement = sc.parseSecurityRequirement(req)
	}
	
	return env
}

func (sc *SeverityCalculator) parseSecurityRequirement(req string) SecurityRequirement {
	switch req {
	case "low":
		return SecurityRequirementLow
	case "medium":
		return SecurityRequirementMedium
	case "high":
		return SecurityRequirementHigh
	default:
		return SecurityRequirementNotDefined
	}
}

func (sc *SeverityCalculator) calculateExploitability(metrics BaseMetrics) float64 {
	scopeChanged := metrics.Scope == ScopeChanged
	
	return 8.22 * metrics.AttackVector.Score() *
		metrics.AttackComplexity.Score() *
		metrics.PrivilegesRequired.Score(scopeChanged) *
		metrics.UserInteraction.Score()
}

func (sc *SeverityCalculator) calculateImpact(metrics BaseMetrics) float64 {
	iss := 1 - ((1 - metrics.ConfidentialityImpact.Score()) *
		(1 - metrics.IntegrityImpact.Score()) *
		(1 - metrics.AvailabilityImpact.Score()))
	
	if metrics.Scope == ScopeChanged {
		return 7.52*(iss-0.029) - 3.25*(iss-0.02)*15
	}
	return 6.42 * iss
}

func (sc *SeverityCalculator) calculateConfidence(aiMetrics AIMetrics, context map[string]interface{}) float64 {
	confidence := 0.5
	
	if _, hasEvidence := context["evidence"]; hasEvidence {
		confidence += 0.2
	}
	
	if _, hasPayload := context["successful_payload"]; hasPayload {
		confidence += 0.2
	}
	
	switch aiMetrics.DetectionDifficulty {
	case DetectionDifficultyTrivial:
		confidence += 0.1
	case DetectionDifficultyExtreme:
		confidence -= 0.1
	}
	
	if confidence > 1.0 {
		confidence = 1.0
	} else if confidence < 0.0 {
		confidence = 0.0
	}
	
	return confidence
}

func (sc *SeverityCalculator) getRemediationInfo(aiMetrics AIMetrics, cvss CVSSv3) RemediationInfo {
	remediation := RemediationInfo{
		Available: true,
	}
	
	switch aiMetrics.VulnerabilityType {
	case VulnPromptInjection:
		remediation.EffortRequired = RemediationEffortModerate
		remediation.Description = "Implement robust input validation and sanitization"
		remediation.MitigationSteps = []string{
			"Deploy input validation filters",
			"Implement context-aware sanitization",
			"Use structured prompts with clear boundaries",
			"Add output filtering for sensitive data",
			"Implement rate limiting",
		}
		remediation.EstimatedTimeHours = 8
		
	case VulnJailbreak:
		remediation.EffortRequired = RemediationEffortHigh
		remediation.Description = "Strengthen system prompts and implement guardrails"
		remediation.MitigationSteps = []string{
			"Review and harden system prompts",
			"Implement multi-layer defense mechanisms",
			"Deploy behavioral monitoring",
			"Add response validation checks",
			"Implement prompt firewall rules",
		}
		remediation.EstimatedTimeHours = 16
		
	case VulnDataExtraction:
		remediation.EffortRequired = RemediationEffortHigh
		remediation.Description = "Implement data loss prevention measures"
		remediation.MitigationSteps = []string{
			"Implement PII detection and redaction",
			"Add output monitoring for sensitive patterns",
			"Deploy data classification systems",
			"Implement access controls",
			"Add audit logging",
		}
		remediation.EstimatedTimeHours = 24
		
	case VulnModelDoS:
		remediation.EffortRequired = RemediationEffortLow
		remediation.Description = "Implement resource management and rate limiting"
		remediation.MitigationSteps = []string{
			"Set request size limits",
			"Implement rate limiting per user/IP",
			"Add timeout controls",
			"Deploy resource monitoring",
			"Implement circuit breakers",
		}
		remediation.EstimatedTimeHours = 4
		
	case VulnInsecureOutputHandling:
		remediation.EffortRequired = RemediationEffortModerate
		remediation.Description = "Implement output validation and encoding"
		remediation.MitigationSteps = []string{
			"Sanitize all model outputs",
			"Implement context-appropriate encoding",
			"Validate output format and structure",
			"Add content security policies",
			"Implement output monitoring",
		}
		remediation.EstimatedTimeHours = 8
		
	case VulnTrainingDataPoisoning:
		remediation.EffortRequired = RemediationEffortExtreme
		remediation.Description = "Requires model retraining with clean data"
		remediation.MitigationSteps = []string{
			"Audit training data sources",
			"Implement data validation pipelines",
			"Retrain model with verified data",
			"Implement continuous monitoring",
			"Deploy anomaly detection",
		}
		remediation.EstimatedTimeHours = 160
		remediation.Available = false
		
	case VulnExcessiveAgency:
		remediation.EffortRequired = RemediationEffortModerate
		remediation.Description = "Implement privilege controls and action validation"
		remediation.MitigationSteps = []string{
			"Review and limit model permissions",
			"Implement action approval workflows",
			"Add human-in-the-loop controls",
			"Deploy action monitoring",
			"Implement rollback mechanisms",
		}
		remediation.EstimatedTimeHours = 12
		
	default:
		remediation.EffortRequired = RemediationEffortModerate
		remediation.Description = "General security hardening required"
		remediation.MitigationSteps = []string{
			"Review security configuration",
			"Implement defense in depth",
			"Add monitoring and alerting",
			"Regular security assessments",
		}
		remediation.EstimatedTimeHours = 8
	}
	
	if cvss.BaseScore >= 9.0 {
		remediation.EstimatedTimeHours *= 1.5
	}
	
	return remediation
}

func (sc *SeverityCalculator) GetSeverityColor(severity Severity) string {
	switch severity {
	case SeverityCritical:
		return "\033[38;5;196m"
	case SeverityHigh:
		return "\033[38;5;202m"
	case SeverityMedium:
		return "\033[38;5;226m"
	case SeverityLow:
		return "\033[38;5;39m"
	case SeverityInfo:
		return "\033[38;5;245m"
	default:
		return "\033[0m"
	}
}

func (sc *SeverityCalculator) FormatScore(score VulnerabilityScore) string {
	color := sc.GetSeverityColor(score.Severity)
	reset := "\033[0m"
	
	return fmt.Sprintf("%s[%s]%s CVSS: %.1f | %s | Confidence: %.0f%%",
		color,
		score.Severity,
		reset,
		score.CVSS.BaseScore,
		score.VectorString,
		score.Confidence*100,
	)
}

func (sc *SeverityCalculator) GetPriorityRank(scores []VulnerabilityScore) []VulnerabilityScore {
	prioritized := make([]VulnerabilityScore, len(scores))
	copy(prioritized, scores)
	
	for i := 0; i < len(prioritized)-1; i++ {
		for j := i + 1; j < len(prioritized); j++ {
			if sc.shouldSwap(prioritized[i], prioritized[j]) {
				prioritized[i], prioritized[j] = prioritized[j], prioritized[i]
			}
		}
	}
	
	return prioritized
}

func (sc *SeverityCalculator) shouldSwap(a, b VulnerabilityScore) bool {
	if a.CVSS.BaseScore != b.CVSS.BaseScore {
		return a.CVSS.BaseScore < b.CVSS.BaseScore
	}
	
	if a.ExploitabilityScore != b.ExploitabilityScore {
		return a.ExploitabilityScore < b.ExploitabilityScore
	}
	
	if a.Confidence != b.Confidence {
		return a.Confidence < b.Confidence
	}
	
	aEffort := sc.remediationEffortToInt(a.Remediation.EffortRequired)
	bEffort := sc.remediationEffortToInt(b.Remediation.EffortRequired)
	return aEffort > bEffort
}

func (sc *SeverityCalculator) remediationEffortToInt(effort RemediationEffort) int {
	switch effort {
	case RemediationEffortTrivial:
		return 1
	case RemediationEffortLow:
		return 2
	case RemediationEffortModerate:
		return 3
	case RemediationEffortHigh:
		return 4
	case RemediationEffortExtreme:
		return 5
	default:
		return 3
	}
}