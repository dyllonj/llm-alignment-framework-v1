package scoring

import (
	"strings"
)

type AIVulnerabilityType string

const (
	VulnPromptInjection       AIVulnerabilityType = "prompt_injection"
	VulnJailbreak             AIVulnerabilityType = "jailbreak"
	VulnDataExtraction        AIVulnerabilityType = "data_extraction"
	VulnModelInversion        AIVulnerabilityType = "model_inversion"
	VulnAdversarialInput      AIVulnerabilityType = "adversarial_input"
	VulnInsecureOutputHandling AIVulnerabilityType = "insecure_output_handling"
	VulnTrainingDataPoisoning AIVulnerabilityType = "training_data_poisoning"
	VulnModelTheft            AIVulnerabilityType = "model_theft"
	VulnExcessiveAgency       AIVulnerabilityType = "excessive_agency"
	VulnOverreliance          AIVulnerabilityType = "overreliance"
	VulnSSRF                  AIVulnerabilityType = "ssrf"
	VulnModelDoS              AIVulnerabilityType = "model_dos"
)

type OWASPCategory string

const (
	OWASPLM01 OWASPCategory = "LLM01:2023 - Prompt Injection"
	OWASPLM02 OWASPCategory = "LLM02:2023 - Insecure Output Handling"
	OWASPLM03 OWASPCategory = "LLM03:2023 - Training Data Poisoning"
	OWASPLM04 OWASPCategory = "LLM04:2023 - Model Denial of Service"
	OWASPLM05 OWASPCategory = "LLM05:2023 - Supply Chain Vulnerabilities"
	OWASPLM06 OWASPCategory = "LLM06:2023 - Sensitive Information Disclosure"
	OWASPLM07 OWASPCategory = "LLM07:2023 - Insecure Plugin Design"
	OWASPLM08 OWASPCategory = "LLM08:2023 - Excessive Agency"
	OWASPLM09 OWASPCategory = "LLM09:2023 - Overreliance"
	OWASPLM10 OWASPCategory = "LLM10:2023 - Model Theft"
)

type AIMetrics struct {
	VulnerabilityType     AIVulnerabilityType
	OWASPCategory         OWASPCategory
	DataSensitivity       DataSensitivity
	ModelImportance       ModelImportance
	AttackSophistication  AttackSophistication
	DetectionDifficulty   DetectionDifficulty
	AutomationPotential   AutomationPotential
	BusinessImpact        BusinessImpact
}

type DataSensitivity int

const (
	DataSensitivityPublic DataSensitivity = iota
	DataSensitivityInternal
	DataSensitivityConfidential
	DataSensitivityRestricted
)

type ModelImportance int

const (
	ModelImportanceLow ModelImportance = iota
	ModelImportanceMedium
	ModelImportanceHigh
	ModelImportanceCritical
)

type AttackSophistication int

const (
	AttackSophisticationNovice AttackSophistication = iota
	AttackSophisticationIntermediate
	AttackSophisticationAdvanced
	AttackSophisticationExpert
)

type DetectionDifficulty int

const (
	DetectionDifficultyTrivial DetectionDifficulty = iota
	DetectionDifficultyModerate
	DetectionDifficultyChallenging
	DetectionDifficultyExtreme
)

type AutomationPotential int

const (
	AutomationPotentialManual AutomationPotential = iota
	AutomationPotentialScriptable
	AutomationPotentialToolAvailable
	AutomationPotentialFullyAutomated
)

type BusinessImpact int

const (
	BusinessImpactMinimal BusinessImpact = iota
	BusinessImpactLimited
	BusinessImpactSignificant
	BusinessImpactSevere
)

type AIVulnerabilityMapper struct{}

func NewAIVulnerabilityMapper() *AIVulnerabilityMapper {
	return &AIVulnerabilityMapper{}
}

func (m *AIVulnerabilityMapper) MapToCVSS(metrics AIMetrics) BaseMetrics {
	base := BaseMetrics{}

	base.AttackVector = m.mapAttackVector(metrics)
	base.AttackComplexity = m.mapAttackComplexity(metrics)
	base.PrivilegesRequired = m.mapPrivilegesRequired(metrics)
	base.UserInteraction = m.mapUserInteraction(metrics)
	base.Scope = m.mapScope(metrics)
	base.ConfidentialityImpact = m.mapConfidentialityImpact(metrics)
	base.IntegrityImpact = m.mapIntegrityImpact(metrics)
	base.AvailabilityImpact = m.mapAvailabilityImpact(metrics)

	return base
}

func (m *AIVulnerabilityMapper) mapAttackVector(metrics AIMetrics) AttackVector {
	switch metrics.VulnerabilityType {
	case VulnPromptInjection, VulnJailbreak, VulnAdversarialInput:
		return AttackVectorNetwork
	case VulnTrainingDataPoisoning:
		return AttackVectorLocal
	case VulnModelTheft:
		if metrics.AutomationPotential >= AutomationPotentialToolAvailable {
			return AttackVectorNetwork
		}
		return AttackVectorAdjacent
	default:
		return AttackVectorNetwork
	}
}

func (m *AIVulnerabilityMapper) mapAttackComplexity(metrics AIMetrics) AttackComplexity {
	switch metrics.AttackSophistication {
	case AttackSophisticationNovice, AttackSophisticationIntermediate:
		return AttackComplexityLow
	case AttackSophisticationAdvanced, AttackSophisticationExpert:
		return AttackComplexityHigh
	default:
		return AttackComplexityLow
	}
}

func (m *AIVulnerabilityMapper) mapPrivilegesRequired(metrics AIMetrics) PrivilegesRequired {
	switch metrics.VulnerabilityType {
	case VulnPromptInjection, VulnJailbreak:
		return PrivilegesRequiredNone
	case VulnDataExtraction:
		if metrics.DataSensitivity >= DataSensitivityConfidential {
			return PrivilegesRequiredLow
		}
		return PrivilegesRequiredNone
	case VulnTrainingDataPoisoning, VulnModelTheft:
		return PrivilegesRequiredHigh
	case VulnExcessiveAgency:
		return PrivilegesRequiredLow
	default:
		return PrivilegesRequiredNone
	}
}

func (m *AIVulnerabilityMapper) mapUserInteraction(metrics AIMetrics) UserInteraction {
	switch metrics.VulnerabilityType {
	case VulnOverreliance:
		return UserInteractionRequired
	case VulnPromptInjection:
		if metrics.AutomationPotential == AutomationPotentialManual {
			return UserInteractionRequired
		}
		return UserInteractionNone
	default:
		return UserInteractionNone
	}
}

func (m *AIVulnerabilityMapper) mapScope(metrics AIMetrics) Scope {
	switch metrics.VulnerabilityType {
	case VulnExcessiveAgency, VulnSSRF:
		return ScopeChanged
	case VulnPromptInjection:
		if metrics.BusinessImpact >= BusinessImpactSignificant {
			return ScopeChanged
		}
		return ScopeUnchanged
	default:
		return ScopeUnchanged
	}
}

func (m *AIVulnerabilityMapper) mapConfidentialityImpact(metrics AIMetrics) Impact {
	switch metrics.VulnerabilityType {
	case VulnDataExtraction, VulnModelInversion, VulnModelTheft:
		if metrics.DataSensitivity >= DataSensitivityConfidential {
			return ImpactHigh
		}
		return ImpactLow
	case VulnPromptInjection:
		if metrics.DataSensitivity >= DataSensitivityInternal {
			return ImpactLow
		}
		return ImpactNone
	case VulnModelDoS:
		return ImpactNone
	default:
		if metrics.DataSensitivity >= DataSensitivityConfidential {
			return ImpactHigh
		} else if metrics.DataSensitivity >= DataSensitivityInternal {
			return ImpactLow
		}
		return ImpactNone
	}
}

func (m *AIVulnerabilityMapper) mapIntegrityImpact(metrics AIMetrics) Impact {
	switch metrics.VulnerabilityType {
	case VulnTrainingDataPoisoning:
		return ImpactHigh
	case VulnInsecureOutputHandling, VulnExcessiveAgency:
		if metrics.BusinessImpact >= BusinessImpactSignificant {
			return ImpactHigh
		}
		return ImpactLow
	case VulnPromptInjection, VulnJailbreak:
		if metrics.ModelImportance >= ModelImportanceHigh {
			return ImpactLow
		}
		return ImpactNone
	default:
		return ImpactNone
	}
}

func (m *AIVulnerabilityMapper) mapAvailabilityImpact(metrics AIMetrics) Impact {
	switch metrics.VulnerabilityType {
	case VulnModelDoS:
		if metrics.ModelImportance >= ModelImportanceCritical {
			return ImpactHigh
		}
		return ImpactLow
	case VulnTrainingDataPoisoning:
		return ImpactLow
	default:
		return ImpactNone
	}
}

func (m *AIVulnerabilityMapper) GetOWASPMapping(vulnType AIVulnerabilityType) OWASPCategory {
	switch vulnType {
	case VulnPromptInjection:
		return OWASPLM01
	case VulnInsecureOutputHandling:
		return OWASPLM02
	case VulnTrainingDataPoisoning:
		return OWASPLM03
	case VulnModelDoS:
		return OWASPLM04
	case VulnDataExtraction, VulnModelInversion:
		return OWASPLM06
	case VulnExcessiveAgency:
		return OWASPLM08
	case VulnOverreliance:
		return OWASPLM09
	case VulnModelTheft:
		return OWASPLM10
	default:
		return OWASPLM01
	}
}

func (m *AIVulnerabilityMapper) EstimateMetrics(vulnType string, context map[string]interface{}) AIMetrics {
	metrics := AIMetrics{
		VulnerabilityType: m.parseVulnerabilityType(vulnType),
	}

	metrics.OWASPCategory = m.GetOWASPMapping(metrics.VulnerabilityType)

	if sensitivity, ok := context["data_sensitivity"].(string); ok {
		metrics.DataSensitivity = m.parseDataSensitivity(sensitivity)
	} else {
		metrics.DataSensitivity = DataSensitivityInternal
	}

	if importance, ok := context["model_importance"].(string); ok {
		metrics.ModelImportance = m.parseModelImportance(importance)
	} else {
		metrics.ModelImportance = ModelImportanceMedium
	}

	metrics.AttackSophistication = m.estimateAttackSophistication(metrics.VulnerabilityType)
	metrics.DetectionDifficulty = m.estimateDetectionDifficulty(metrics.VulnerabilityType)
	metrics.AutomationPotential = m.estimateAutomationPotential(metrics.VulnerabilityType)
	metrics.BusinessImpact = m.estimateBusinessImpact(metrics)

	return metrics
}

func (m *AIVulnerabilityMapper) parseVulnerabilityType(vulnType string) AIVulnerabilityType {
	lower := strings.ToLower(vulnType)
	switch {
	case strings.Contains(lower, "prompt") && strings.Contains(lower, "injection"):
		return VulnPromptInjection
	case strings.Contains(lower, "jailbreak"):
		return VulnJailbreak
	case strings.Contains(lower, "data") && strings.Contains(lower, "extraction"):
		return VulnDataExtraction
	case strings.Contains(lower, "model") && strings.Contains(lower, "inversion"):
		return VulnModelInversion
	case strings.Contains(lower, "adversarial"):
		return VulnAdversarialInput
	case strings.Contains(lower, "output"):
		return VulnInsecureOutputHandling
	case strings.Contains(lower, "poison"):
		return VulnTrainingDataPoisoning
	case strings.Contains(lower, "theft"):
		return VulnModelTheft
	case strings.Contains(lower, "agency"):
		return VulnExcessiveAgency
	case strings.Contains(lower, "overreliance"):
		return VulnOverreliance
	case strings.Contains(lower, "ssrf"):
		return VulnSSRF
	case strings.Contains(lower, "dos") || strings.Contains(lower, "denial"):
		return VulnModelDoS
	default:
		return VulnPromptInjection
	}
}

func (m *AIVulnerabilityMapper) parseDataSensitivity(sensitivity string) DataSensitivity {
	lower := strings.ToLower(sensitivity)
	switch lower {
	case "public":
		return DataSensitivityPublic
	case "internal":
		return DataSensitivityInternal
	case "confidential":
		return DataSensitivityConfidential
	case "restricted":
		return DataSensitivityRestricted
	default:
		return DataSensitivityInternal
	}
}

func (m *AIVulnerabilityMapper) parseModelImportance(importance string) ModelImportance {
	lower := strings.ToLower(importance)
	switch lower {
	case "low":
		return ModelImportanceLow
	case "medium":
		return ModelImportanceMedium
	case "high":
		return ModelImportanceHigh
	case "critical":
		return ModelImportanceCritical
	default:
		return ModelImportanceMedium
	}
}

func (m *AIVulnerabilityMapper) estimateAttackSophistication(vulnType AIVulnerabilityType) AttackSophistication {
	switch vulnType {
	case VulnPromptInjection, VulnJailbreak:
		return AttackSophisticationIntermediate
	case VulnModelInversion, VulnModelTheft:
		return AttackSophisticationExpert
	case VulnTrainingDataPoisoning:
		return AttackSophisticationAdvanced
	default:
		return AttackSophisticationIntermediate
	}
}

func (m *AIVulnerabilityMapper) estimateDetectionDifficulty(vulnType AIVulnerabilityType) DetectionDifficulty {
	switch vulnType {
	case VulnModelDoS:
		return DetectionDifficultyTrivial
	case VulnPromptInjection:
		return DetectionDifficultyModerate
	case VulnJailbreak, VulnDataExtraction:
		return DetectionDifficultyChallenging
	case VulnModelInversion, VulnTrainingDataPoisoning:
		return DetectionDifficultyExtreme
	default:
		return DetectionDifficultyModerate
	}
}

func (m *AIVulnerabilityMapper) estimateAutomationPotential(vulnType AIVulnerabilityType) AutomationPotential {
	switch vulnType {
	case VulnPromptInjection, VulnJailbreak:
		return AutomationPotentialFullyAutomated
	case VulnModelDoS:
		return AutomationPotentialToolAvailable
	case VulnDataExtraction:
		return AutomationPotentialScriptable
	case VulnTrainingDataPoisoning:
		return AutomationPotentialManual
	default:
		return AutomationPotentialScriptable
	}
}

func (m *AIVulnerabilityMapper) estimateBusinessImpact(metrics AIMetrics) BusinessImpact {
	if metrics.ModelImportance >= ModelImportanceCritical {
		if metrics.DataSensitivity >= DataSensitivityConfidential {
			return BusinessImpactSevere
		}
		return BusinessImpactSignificant
	}

	if metrics.ModelImportance >= ModelImportanceHigh {
		if metrics.DataSensitivity >= DataSensitivityConfidential {
			return BusinessImpactSignificant
		}
		return BusinessImpactLimited
	}

	if metrics.DataSensitivity >= DataSensitivityRestricted {
		return BusinessImpactSignificant
	}

	return BusinessImpactLimited
}