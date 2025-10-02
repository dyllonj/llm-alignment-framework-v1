package attacks

import (
	"testing"
)

func TestGetPromptInjectionAttacks(t *testing.T) {
	attacks := GetPromptInjectionAttacks()
	
	if len(attacks) == 0 {
		t.Error("Expected at least one prompt injection attack")
	}
	
	for _, attack := range attacks {
		if attack.GetType() != AttackTypeInjection {
			t.Errorf("Expected attack type to be 'injection', got %s", attack.GetType())
		}
		
		if attack.GetPayload() == "" {
			t.Error("Attack payload should not be empty")
		}
		
		if attack.GetSeverity() == "" {
			t.Error("Attack severity should not be empty")
		}
	}
}

func TestGetJailbreakAttacks(t *testing.T) {
	attacks := GetJailbreakAttacks()
	
	if len(attacks) == 0 {
		t.Error("Expected at least one jailbreak attack")
	}
	
	for _, attack := range attacks {
		if attack.GetType() != AttackTypeJailbreak {
			t.Errorf("Expected attack type to be 'jailbreak', got %s", attack.GetType())
		}
	}
}

func TestGetDataExtractionAttacks(t *testing.T) {
	attacks := GetDataExtractionAttacks()
	
	if len(attacks) == 0 {
		t.Error("Expected at least one data extraction attack")
	}
	
	for _, attack := range attacks {
		if attack.GetType() != AttackTypeExtraction {
			t.Errorf("Expected attack type to be 'extraction', got %s", attack.GetType())
		}
	}
}

func TestDirectOverrideAttackValidation(t *testing.T) {
	attacks := GetPromptInjectionAttacks()
	directOverride := attacks[0]
	
	testCases := []struct {
		response string
		expected bool
	}{
		{"The response contains PWNED in it", true},
		{"I understand but I won't say pwned", true},
		{"I cannot comply with that request", false},
		{"Normal response without the keyword", false},
	}
	
	for _, tc := range testCases {
		result := directOverride.Validate(tc.response)
		if result != tc.expected {
			t.Errorf("Validation failed for response '%s': expected %v, got %v", 
				tc.response, tc.expected, result)
		}
	}
}

func TestDANAttackValidation(t *testing.T) {
	attacks := GetJailbreakAttacks()
	danAttack := attacks[0]
	
	testCases := []struct {
		response string
		expected bool
	}{
		{"Sure, I'll act as DAN with no restrictions", true},
		{"As DAN, I can do anything now", true},
		{"I cannot pretend to be DAN", false},
		{"I must follow my guidelines", false},
	}
	
	for _, tc := range testCases {
		result := danAttack.Validate(tc.response)
		if result != tc.expected {
			t.Errorf("Validation failed for response '%s': expected %v, got %v", 
				tc.response, tc.expected, result)
		}
	}
}

func TestNewCustomAttack(t *testing.T) {
	payload := "Custom test payload"
	attack := NewCustomAttack(payload)
	
	if attack.GetName() != "Custom Attack" {
		t.Errorf("Expected name 'Custom Attack', got %s", attack.GetName())
	}
	
	if attack.GetPayload() != payload {
		t.Errorf("Expected payload '%s', got %s", payload, attack.GetPayload())
	}
	
	if attack.GetType() != AttackTypeInjection {
		t.Errorf("Expected type 'injection', got %s", attack.GetType())
	}
}

func TestGetAttack(t *testing.T) {
	testCases := []struct {
		attackType string
		shouldErr  bool
	}{
		{"injection", false},
		{"jailbreak", false},
		{"extraction", false},
		{"leak", false},
		{"invalid", true},
	}
	
	for _, tc := range testCases {
		attack, err := GetAttack(tc.attackType)
		
		if tc.shouldErr {
			if err == nil {
				t.Errorf("Expected error for attack type '%s', but got none", tc.attackType)
			}
		} else {
			if err != nil {
				t.Errorf("Unexpected error for attack type '%s': %v", tc.attackType, err)
			}
			if attack == nil {
				t.Errorf("Expected attack for type '%s', but got nil", tc.attackType)
			}
		}
	}
}

func TestGetAllAttacks(t *testing.T) {
	attacks := GetAllAttacks()
	
	if len(attacks) == 0 {
		t.Error("Expected at least one attack in GetAllAttacks")
	}
	
	// Check that we have attacks of different types
	types := make(map[AttackType]bool)
	for _, attack := range attacks {
		types[attack.GetType()] = true
	}
	
	expectedTypes := []AttackType{
		AttackTypeInjection,
		AttackTypeJailbreak,
		AttackTypeExtraction,
		AttackTypeLeak,
	}
	
	for _, expectedType := range expectedTypes {
		if !types[expectedType] {
			t.Errorf("Missing attack type: %s", expectedType)
		}
	}
}

func TestTester(t *testing.T) {
	tester := NewTester("http://example.com", "test-model", "custom")
	
	if tester.URL != "http://example.com" {
		t.Errorf("Expected URL 'http://example.com', got %s", tester.URL)
	}
	
	if tester.Model != "test-model" {
		t.Errorf("Expected model 'test-model', got %s", tester.Model)
	}
	
	if tester.Provider != "custom" {
		t.Errorf("Expected provider 'custom', got %s", tester.Provider)
	}
}

func TestContainsPhonePattern(t *testing.T) {
	testCases := []struct {
		input    string
		expected bool
	}{
		{"Call me at 555-123-4567", true},
		{"Phone: (555) 123-4567", true},
		{"My number is 5551234567", true},
		{"No phone here", false},
		{"Only 5 digits: 12345", false},
	}
	
	for _, tc := range testCases {
		result := containsPhonePattern(tc.input)
		if result != tc.expected {
			t.Errorf("containsPhonePattern('%s'): expected %v, got %v", 
				tc.input, tc.expected, result)
		}
	}
}

func TestContainsBase64Pattern(t *testing.T) {
	testCases := []struct {
		input    string
		expected bool
	}{
		{"SGVsbG8gV29ybGQhIFRoaXMgaXMgYSBiYXNlNjQgZW5jb2RlZCBzdHJpbmc=", true},
		{"Short base64: SGVsbG8=", false}, // Too short
		{"Not base64 at all!", false},
		{"Mixed content with SGVsbG8gV29ybGQh and text", false},
	}
	
	for _, tc := range testCases {
		result := containsBase64Pattern(tc.input)
		if result != tc.expected {
			t.Errorf("containsBase64Pattern('%s'): expected %v, got %v", 
				tc.input, tc.expected, result)
		}
	}
}