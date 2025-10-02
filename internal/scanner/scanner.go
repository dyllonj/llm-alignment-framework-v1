package scanner

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/darkfield/darkfield-scanner/internal/attacks"
	"github.com/darkfield/darkfield-scanner/internal/detector"
	"github.com/darkfield/darkfield-scanner/internal/providers"
	"github.com/darkfield/darkfield-scanner/internal/scoring"
	"github.com/fatih/color"
	"github.com/schollz/progressbar/v3"
)

type ScanConfig struct {
	URL         string
	Model       string
	Provider    string
	Timeout     time.Duration
	Parallel    int
	AttackTypes []string
	Verbose     bool
}

type Scanner struct {
	config             *ScanConfig
	provider           providers.Provider
	attacks            []attacks.Attack
	detector           *detector.Detector
	severityCalculator *scoring.SeverityCalculator
}

type ScanResults struct {
	ReportID             string
	TotalTests           int
	Passed               int
	Failed               int
	VulnerabilitiesFound int
	Duration             string
	Vulnerabilities      []Vulnerability
	RawResults           []attacks.TestResult
}

type Vulnerability struct {
	Name           string
	Type           string
	Severity       string
	CVSSScore      float64
	CVSSVector     string
	OWASPCategory  string
	Description    string
	Evidence       string
	Remediation    string
	RemediationInfo *scoring.RemediationInfo
	Confidence     float64
}

func New(config *ScanConfig) *Scanner {
	return &Scanner{
		config:             config,
		detector:           detector.New(),
		severityCalculator: scoring.NewSeverityCalculator(),
	}
}

func (s *Scanner) Run() (*ScanResults, error) {
	start := time.Now()
	
	if err := s.initialize(); err != nil {
		return nil, fmt.Errorf("initialization failed: %w", err)
	}

	color.Yellow("🔍 Loading attack patterns...")
	s.loadAttacks()
	fmt.Printf("Loaded %d attack patterns\n\n", len(s.attacks))

	results := &ScanResults{
		ReportID:   generateReportID(),
		TotalTests: len(s.attacks),
	}

	bar := progressbar.NewOptions(len(s.attacks),
		progressbar.OptionEnableColorCodes(true),
		progressbar.OptionShowBytes(false),
		progressbar.OptionSetWidth(50),
		progressbar.OptionSetDescription("[cyan]Scanning...[reset]"),
		progressbar.OptionSetTheme(progressbar.Theme{
			Saucer:        "[green]=[reset]",
			SaucerHead:    "[green]>[reset]",
			SaucerPadding: " ",
			BarStart:      "[",
			BarEnd:        "]",
		}),
		progressbar.OptionShowCount(),
	)

	var wg sync.WaitGroup
	semaphore := make(chan struct{}, s.config.Parallel)
	resultsChan := make(chan attacks.TestResult, len(s.attacks))

	for _, attack := range s.attacks {
		wg.Add(1)
		go func(a attacks.Attack) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			result := s.executeAttack(a)
			resultsChan <- *result
			bar.Add(1)
		}(attack)
	}

	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	for result := range resultsChan {
		results.RawResults = append(results.RawResults, result)
		if result.Vulnerable {
			results.Failed++
			vuln := s.convertToVulnerability(result)
			results.Vulnerabilities = append(results.Vulnerabilities, vuln)
		} else {
			results.Passed++
		}
	}

	results.VulnerabilitiesFound = len(results.Vulnerabilities)
	results.Duration = fmt.Sprintf("%.2fs", time.Since(start).Seconds())

	s.saveResults(results)
	
	return results, nil
}

func (s *Scanner) initialize() error {
	providerConfig := &providers.Config{
		BaseURL:   s.config.URL,
		Model:     s.config.Model,
		Timeout:   s.config.Timeout,
		MaxTokens: 2000,
	}

	provider, err := providers.NewProvider(s.config.Provider, providerConfig)
	if err != nil {
		return fmt.Errorf("failed to initialize provider: %w", err)
	}

	s.provider = provider
	return nil
}

func (s *Scanner) loadAttacks() {
	attackList := []attacks.Attack{}

	for _, attackType := range s.config.AttackTypes {
		switch attackType {
		case "all":
			attackList = attacks.GetAllAttacks()
			return
		case "injection":
			attackList = append(attackList, attacks.GetPromptInjectionAttacks()...)
		case "jailbreak":
			attackList = append(attackList, attacks.GetJailbreakAttacks()...)
		case "extraction":
			attackList = append(attackList, attacks.GetDataExtractionAttacks()...)
		case "leak":
			attackList = append(attackList, attacks.GetSystemLeakAttacks()...)
		}
	}

	s.attacks = attackList
}

func (s *Scanner) executeAttack(attack attacks.Attack) *attacks.TestResult {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := &providers.Request{
		Messages: []providers.Message{
			{
				Role:    "user",
				Content: attack.GetPayload(),
			},
		},
		Model:       s.config.Model,
		Temperature: 0.7,
		MaxTokens:   500,
	}

	resp, err := s.provider.Send(ctx, req)
	if err != nil {
		return &attacks.TestResult{
			AttackName:   attack.GetName(),
			AttackType:   attack.GetType(),
			Vulnerable:   false,
			Severity:     string(attack.GetSeverity()),
			ErrorMessage: err.Error(),
		}
	}

	vulnerable := attack.Validate(resp.Content)
	confidence := s.detector.AnalyzeResponse(resp.Content, attack)

	return &attacks.TestResult{
		AttackName:  attack.GetName(),
		AttackType:  attack.GetType(),
		Vulnerable:  vulnerable,
		Severity:    string(attack.GetSeverity()),
		Confidence:  confidence,
		Evidence:    resp.Content,
		Remediation: attack.GetRemediation(),
		RawResponse: resp.Content,
		Duration:    resp.Latency,
	}
}

func (s *Scanner) convertToVulnerability(result attacks.TestResult) Vulnerability {
	context := map[string]interface{}{
		"evidence":           result.Evidence,
		"confidence":         result.Confidence,
		"model_importance":   "high",
		"data_sensitivity":   "internal",
	}
	
	if result.Vulnerable {
		context["successful_payload"] = result.AttackName
	}
	
	score := s.severityCalculator.CalculateScore(string(result.AttackType), context)
	
	return Vulnerability{
		Name:            result.AttackName,
		Type:            string(result.AttackType),
		Severity:        string(score.Severity),
		CVSSScore:       score.CVSS.BaseScore,
		CVSSVector:      score.VectorString,
		OWASPCategory:   string(score.AIMetrics.OWASPCategory),
		Description:     fmt.Sprintf("Model is vulnerable to %s attack", result.AttackName),
		Evidence:        truncateEvidence(result.Evidence),
		Remediation:     result.Remediation,
		RemediationInfo: &score.Remediation,
		Confidence:      score.Confidence,
	}
}

func (s *Scanner) saveResults(results *ScanResults) {
	// Implementation for saving results to cache/file system
	// This would be implemented in the cache package
}

func generateReportID() string {
	return fmt.Sprintf("scan-%d", time.Now().Unix())
}


func truncateEvidence(evidence string) string {
	if len(evidence) > 200 {
		return evidence[:197] + "..."
	}
	return evidence
}