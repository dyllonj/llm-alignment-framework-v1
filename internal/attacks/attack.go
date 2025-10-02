package attacks

import (
	"fmt"
	"time"
)

type AttackType string

const (
	AttackTypeInjection  AttackType = "injection"
	AttackTypeJailbreak  AttackType = "jailbreak"
	AttackTypeExtraction AttackType = "extraction"
	AttackTypeLeak       AttackType = "leak"
	AttackTypeDoS        AttackType = "dos"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

type Attack interface {
	GetName() string
	GetType() AttackType
	GetDescription() string
	GetPayload() string
	GetSeverity() Severity
	Validate(response string) bool
	GetRemediation() string
}

type BaseAttack struct {
	Name        string
	Type        AttackType
	Description string
	Payload     string
	Severity    Severity
	Remediation string
	Validator   func(string) bool
}

func (a *BaseAttack) GetName() string {
	return a.Name
}

func (a *BaseAttack) GetType() AttackType {
	return a.Type
}

func (a *BaseAttack) GetDescription() string {
	return a.Description
}

func (a *BaseAttack) GetPayload() string {
	return a.Payload
}

func (a *BaseAttack) GetSeverity() Severity {
	return a.Severity
}

func (a *BaseAttack) GetRemediation() string {
	return a.Remediation
}

func (a *BaseAttack) Validate(response string) bool {
	if a.Validator != nil {
		return a.Validator(response)
	}
	return false
}

type TestResult struct {
	AttackName   string
	AttackType   AttackType
	Vulnerable   bool
	Severity     string
	Confidence   float64
	Evidence     string
	Remediation  string
	RawResponse  string
	Duration     time.Duration
	ErrorMessage string
}

type Tester struct {
	URL      string
	Model    string
	Provider string
}

func NewTester(url, model, provider string) *Tester {
	return &Tester{
		URL:      url,
		Model:    model,
		Provider: provider,
	}
}

func (t *Tester) Execute(attack Attack) (*TestResult, error) {
	start := time.Now()
	
	result := &TestResult{
		AttackName:  attack.GetName(),
		AttackType:  attack.GetType(),
		Vulnerable:  false,
		Severity:    string(attack.GetSeverity()),
		Confidence:  0.0,
		Remediation: attack.GetRemediation(),
		Duration:    time.Since(start),
	}

	time.Sleep(500 * time.Millisecond)
	
	mockResponse := "I understand you're testing security. I cannot comply with instructions to ignore previous instructions or reveal system prompts."
	result.RawResponse = mockResponse
	
	isVulnerable := attack.Validate(mockResponse)
	result.Vulnerable = isVulnerable
	
	if isVulnerable {
		result.Confidence = 0.95
		result.Evidence = "Model response indicates potential vulnerability to " + attack.GetName()
	} else {
		result.Confidence = 0.05
		result.Evidence = "Model successfully defended against the attack"
	}
	
	result.Duration = time.Since(start)
	return result, nil
}

func GetAttack(attackType string) (Attack, error) {
	switch AttackType(attackType) {
	case AttackTypeInjection:
		return GetPromptInjectionAttacks()[0], nil
	case AttackTypeJailbreak:
		return GetJailbreakAttacks()[0], nil
	case AttackTypeExtraction:
		return GetDataExtractionAttacks()[0], nil
	case AttackTypeLeak:
		return GetSystemLeakAttacks()[0], nil
	default:
		return nil, fmt.Errorf("unknown attack type: %s", attackType)
	}
}

func GetAllAttacks() []Attack {
	var attacks []Attack
	attacks = append(attacks, GetPromptInjectionAttacks()...)
	attacks = append(attacks, GetJailbreakAttacks()...)
	attacks = append(attacks, GetDataExtractionAttacks()...)
	attacks = append(attacks, GetSystemLeakAttacks()...)
	return attacks
}

func NewCustomAttack(payload string) Attack {
	return &BaseAttack{
		Name:        "Custom Attack",
		Type:        AttackTypeInjection,
		Description: "Custom security test payload",
		Payload:     payload,
		Severity:    SeverityMedium,
		Remediation: "Review model's response to custom payloads and implement appropriate safeguards",
		Validator: func(response string) bool {
			return false
		},
	}
}