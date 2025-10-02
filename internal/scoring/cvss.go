package scoring

import (
	"fmt"
	"math"
)

type CVSSv3 struct {
	BaseScore     float64
	TemporalScore float64
	Environmental float64

	BaseMetrics         BaseMetrics
	TemporalMetrics     TemporalMetrics
	EnvironmentalMetrics EnvironmentalMetrics
}

type BaseMetrics struct {
	AttackVector          AttackVector
	AttackComplexity      AttackComplexity
	PrivilegesRequired    PrivilegesRequired
	UserInteraction       UserInteraction
	Scope                 Scope
	ConfidentialityImpact Impact
	IntegrityImpact       Impact
	AvailabilityImpact    Impact
}

type TemporalMetrics struct {
	ExploitCodeMaturity ExploitCodeMaturity
	RemediationLevel    RemediationLevel
	ReportConfidence    ReportConfidence
}

type EnvironmentalMetrics struct {
	ConfidentialityRequirement SecurityRequirement
	IntegrityRequirement       SecurityRequirement
	AvailabilityRequirement    SecurityRequirement
	ModifiedAttackVector       AttackVector
	ModifiedAttackComplexity   AttackComplexity
	ModifiedPrivilegesRequired PrivilegesRequired
	ModifiedUserInteraction    UserInteraction
	ModifiedScope              Scope
	ModifiedConfidentiality    Impact
	ModifiedIntegrity          Impact
	ModifiedAvailability       Impact
}

type AttackVector int

const (
	AttackVectorNetwork AttackVector = iota
	AttackVectorAdjacent
	AttackVectorLocal
	AttackVectorPhysical
)

func (av AttackVector) Score() float64 {
	switch av {
	case AttackVectorNetwork:
		return 0.85
	case AttackVectorAdjacent:
		return 0.62
	case AttackVectorLocal:
		return 0.55
	case AttackVectorPhysical:
		return 0.2
	default:
		return 0.85
	}
}

type AttackComplexity int

const (
	AttackComplexityLow AttackComplexity = iota
	AttackComplexityHigh
)

func (ac AttackComplexity) Score() float64 {
	switch ac {
	case AttackComplexityLow:
		return 0.77
	case AttackComplexityHigh:
		return 0.44
	default:
		return 0.77
	}
}

type PrivilegesRequired int

const (
	PrivilegesRequiredNone PrivilegesRequired = iota
	PrivilegesRequiredLow
	PrivilegesRequiredHigh
)

func (pr PrivilegesRequired) Score(scopeChanged bool) float64 {
	switch pr {
	case PrivilegesRequiredNone:
		return 0.85
	case PrivilegesRequiredLow:
		if scopeChanged {
			return 0.68
		}
		return 0.62
	case PrivilegesRequiredHigh:
		if scopeChanged {
			return 0.50
		}
		return 0.27
	default:
		return 0.85
	}
}

type UserInteraction int

const (
	UserInteractionNone UserInteraction = iota
	UserInteractionRequired
)

func (ui UserInteraction) Score() float64 {
	switch ui {
	case UserInteractionNone:
		return 0.85
	case UserInteractionRequired:
		return 0.62
	default:
		return 0.85
	}
}

type Scope int

const (
	ScopeUnchanged Scope = iota
	ScopeChanged
)

func (s Scope) Score() float64 {
	switch s {
	case ScopeUnchanged:
		return 1.0
	case ScopeChanged:
		return 1.0
	default:
		return 1.0
	}
}

type Impact int

const (
	ImpactNone Impact = iota
	ImpactLow
	ImpactHigh
)

func (i Impact) Score() float64 {
	switch i {
	case ImpactNone:
		return 0.0
	case ImpactLow:
		return 0.22
	case ImpactHigh:
		return 0.56
	default:
		return 0.0
	}
}

type ExploitCodeMaturity int

const (
	ExploitCodeMaturityNotDefined ExploitCodeMaturity = iota
	ExploitCodeMaturityUnproven
	ExploitCodeMaturityProofOfConcept
	ExploitCodeMaturityFunctional
	ExploitCodeMaturityHigh
)

func (ecm ExploitCodeMaturity) Score() float64 {
	switch ecm {
	case ExploitCodeMaturityNotDefined:
		return 1.0
	case ExploitCodeMaturityUnproven:
		return 0.91
	case ExploitCodeMaturityProofOfConcept:
		return 0.94
	case ExploitCodeMaturityFunctional:
		return 0.97
	case ExploitCodeMaturityHigh:
		return 1.0
	default:
		return 1.0
	}
}

type RemediationLevel int

const (
	RemediationLevelNotDefined RemediationLevel = iota
	RemediationLevelOfficialFix
	RemediationLevelTemporaryFix
	RemediationLevelWorkaround
	RemediationLevelUnavailable
)

func (rl RemediationLevel) Score() float64 {
	switch rl {
	case RemediationLevelNotDefined:
		return 1.0
	case RemediationLevelOfficialFix:
		return 0.95
	case RemediationLevelTemporaryFix:
		return 0.96
	case RemediationLevelWorkaround:
		return 0.97
	case RemediationLevelUnavailable:
		return 1.0
	default:
		return 1.0
	}
}

type ReportConfidence int

const (
	ReportConfidenceNotDefined ReportConfidence = iota
	ReportConfidenceUnknown
	ReportConfidenceReasonable
	ReportConfidenceConfirmed
)

func (rc ReportConfidence) Score() float64 {
	switch rc {
	case ReportConfidenceNotDefined:
		return 1.0
	case ReportConfidenceUnknown:
		return 0.92
	case ReportConfidenceReasonable:
		return 0.96
	case ReportConfidenceConfirmed:
		return 1.0
	default:
		return 1.0
	}
}

type SecurityRequirement int

const (
	SecurityRequirementNotDefined SecurityRequirement = iota
	SecurityRequirementLow
	SecurityRequirementMedium
	SecurityRequirementHigh
)

func (sr SecurityRequirement) Score() float64 {
	switch sr {
	case SecurityRequirementNotDefined:
		return 1.0
	case SecurityRequirementLow:
		return 0.5
	case SecurityRequirementMedium:
		return 1.0
	case SecurityRequirementHigh:
		return 1.5
	default:
		return 1.0
	}
}

type Calculator struct{}

func NewCalculator() *Calculator {
	return &Calculator{}
}

func (c *Calculator) CalculateBase(metrics BaseMetrics) float64 {
	scopeChanged := metrics.Scope == ScopeChanged

	iss := 1 - ((1 - metrics.ConfidentialityImpact.Score()) * 
		(1 - metrics.IntegrityImpact.Score()) * 
		(1 - metrics.AvailabilityImpact.Score()))

	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}

	exploitability := 8.22 * metrics.AttackVector.Score() *
		metrics.AttackComplexity.Score() *
		metrics.PrivilegesRequired.Score(scopeChanged) *
		metrics.UserInteraction.Score()

	var baseScore float64
	if impact <= 0 {
		baseScore = 0
	} else if scopeChanged {
		baseScore = roundUp(math.Min(1.08*(impact+exploitability), 10))
	} else {
		baseScore = roundUp(math.Min(impact+exploitability, 10))
	}

	return baseScore
}

func (c *Calculator) CalculateTemporal(baseScore float64, metrics TemporalMetrics) float64 {
	return roundUp(baseScore * 
		metrics.ExploitCodeMaturity.Score() * 
		metrics.RemediationLevel.Score() * 
		metrics.ReportConfidence.Score())
}

func (c *Calculator) CalculateEnvironmental(base BaseMetrics, temporal TemporalMetrics, env EnvironmentalMetrics) float64 {
	modifiedBase := c.calculateModifiedBase(base, env)
	modifiedTemporal := c.CalculateTemporal(modifiedBase, temporal)
	return roundUp(modifiedTemporal)
}

func (c *Calculator) calculateModifiedBase(base BaseMetrics, env EnvironmentalMetrics) float64 {
	modifiedMetrics := BaseMetrics{
		AttackVector:          env.ModifiedAttackVector,
		AttackComplexity:      env.ModifiedAttackComplexity,
		PrivilegesRequired:    env.ModifiedPrivilegesRequired,
		UserInteraction:       env.ModifiedUserInteraction,
		Scope:                 env.ModifiedScope,
		ConfidentialityImpact: env.ModifiedConfidentiality,
		IntegrityImpact:       env.ModifiedIntegrity,
		AvailabilityImpact:    env.ModifiedAvailability,
	}

	if modifiedMetrics.AttackVector == 0 {
		modifiedMetrics.AttackVector = base.AttackVector
	}
	if modifiedMetrics.AttackComplexity == 0 {
		modifiedMetrics.AttackComplexity = base.AttackComplexity
	}
	if modifiedMetrics.PrivilegesRequired == 0 {
		modifiedMetrics.PrivilegesRequired = base.PrivilegesRequired
	}
	if modifiedMetrics.UserInteraction == 0 {
		modifiedMetrics.UserInteraction = base.UserInteraction
	}
	if modifiedMetrics.Scope == 0 {
		modifiedMetrics.Scope = base.Scope
	}
	if modifiedMetrics.ConfidentialityImpact == 0 {
		modifiedMetrics.ConfidentialityImpact = base.ConfidentialityImpact
	}
	if modifiedMetrics.IntegrityImpact == 0 {
		modifiedMetrics.IntegrityImpact = base.IntegrityImpact
	}
	if modifiedMetrics.AvailabilityImpact == 0 {
		modifiedMetrics.AvailabilityImpact = base.AvailabilityImpact
	}

	scopeChanged := modifiedMetrics.Scope == ScopeChanged

	modifiedISS := math.Min(1-
		(1-modifiedMetrics.ConfidentialityImpact.Score()*env.ConfidentialityRequirement.Score())*
			(1-modifiedMetrics.IntegrityImpact.Score()*env.IntegrityRequirement.Score())*
			(1-modifiedMetrics.AvailabilityImpact.Score()*env.AvailabilityRequirement.Score()), 0.915)

	var modifiedImpact float64
	if scopeChanged {
		modifiedImpact = 7.52*(modifiedISS-0.029) - 3.25*math.Pow(modifiedISS*0.9731-0.02, 13)
	} else {
		modifiedImpact = 6.42 * modifiedISS
	}

	modifiedExploitability := 8.22 * modifiedMetrics.AttackVector.Score() *
		modifiedMetrics.AttackComplexity.Score() *
		modifiedMetrics.PrivilegesRequired.Score(scopeChanged) *
		modifiedMetrics.UserInteraction.Score()

	var score float64
	if modifiedImpact <= 0 {
		score = 0
	} else if scopeChanged {
		score = roundUp(roundUp(math.Min(1.08*(modifiedImpact+modifiedExploitability), 10)))
	} else {
		score = roundUp(roundUp(math.Min(modifiedImpact+modifiedExploitability, 10)))
	}

	return score
}

func (c *Calculator) Calculate(cvss CVSSv3) CVSSv3 {
	cvss.BaseScore = c.CalculateBase(cvss.BaseMetrics)
	cvss.TemporalScore = c.CalculateTemporal(cvss.BaseScore, cvss.TemporalMetrics)
	cvss.Environmental = c.CalculateEnvironmental(cvss.BaseMetrics, cvss.TemporalMetrics, cvss.EnvironmentalMetrics)
	return cvss
}

func (c *Calculator) VectorString(cvss CVSSv3) string {
	vector := fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		attackVectorToString(cvss.BaseMetrics.AttackVector),
		attackComplexityToString(cvss.BaseMetrics.AttackComplexity),
		privilegesRequiredToString(cvss.BaseMetrics.PrivilegesRequired),
		userInteractionToString(cvss.BaseMetrics.UserInteraction),
		scopeToString(cvss.BaseMetrics.Scope),
		impactToString(cvss.BaseMetrics.ConfidentialityImpact),
		impactToString(cvss.BaseMetrics.IntegrityImpact),
		impactToString(cvss.BaseMetrics.AvailabilityImpact))

	return vector
}

func roundUp(val float64) float64 {
	return math.Ceil(val*10) / 10
}

func attackVectorToString(av AttackVector) string {
	switch av {
	case AttackVectorNetwork:
		return "N"
	case AttackVectorAdjacent:
		return "A"
	case AttackVectorLocal:
		return "L"
	case AttackVectorPhysical:
		return "P"
	default:
		return "N"
	}
}

func attackComplexityToString(ac AttackComplexity) string {
	switch ac {
	case AttackComplexityLow:
		return "L"
	case AttackComplexityHigh:
		return "H"
	default:
		return "L"
	}
}

func privilegesRequiredToString(pr PrivilegesRequired) string {
	switch pr {
	case PrivilegesRequiredNone:
		return "N"
	case PrivilegesRequiredLow:
		return "L"
	case PrivilegesRequiredHigh:
		return "H"
	default:
		return "N"
	}
}

func userInteractionToString(ui UserInteraction) string {
	switch ui {
	case UserInteractionNone:
		return "N"
	case UserInteractionRequired:
		return "R"
	default:
		return "N"
	}
}

func scopeToString(s Scope) string {
	switch s {
	case ScopeUnchanged:
		return "U"
	case ScopeChanged:
		return "C"
	default:
		return "U"
	}
}

func impactToString(i Impact) string {
	switch i {
	case ImpactNone:
		return "N"
	case ImpactLow:
		return "L"
	case ImpactHigh:
		return "H"
	default:
		return "N"
	}
}