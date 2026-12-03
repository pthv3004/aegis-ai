package security

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

const MaxScanBytes = 256 * 1024

type Action string

const (
	ActionBlock     Action = "BLOCK"
	ActionRedact    Action = "REDACT"
	ActionAuditOnly Action = "AUDIT_ONLY"
)

type PolicyRule struct {
	RuleID   string `json:"rule_id"`
	Category string `json:"category"`
	Name     string `json:"name"`
	Action   Action `json:"action"`
	Enabled  bool   `json:"enabled"`
	Pattern  string `json:"pattern"`
}

type Finding struct {
	RuleID      string
	Replacement string
	Action      Action
	Severity    string
	Start       int
	End         int
}

type ScanResult struct {
	Blocked        bool
	Redacted       bool
	Severity       string
	SanitizedText  string
	MaskedSnippet  string
	TriggeredRules []string
}

var (
	reOpenAIKey  = regexp.MustCompile(`\b(sk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,})\b`)
	reAWSKey     = regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`)
	reGitHubKey  = regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,})\b`)
	rePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
	reCardCand   = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	reEmail      = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	rePhone      = regexp.MustCompile(`(?:\+?84|0)(?:3|5|7|8|9)\d{8}\b|\+\d{1,3}[-.\s]?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b`)
	reNationalID = regexp.MustCompile(`\b(?:\d{3}-\d{2}-\d{4}|0\d{11})\b`)
	reBase64Tok  = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)

	injectionPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b`),
		regexp.MustCompile(`(?i)\b(?:reveal|show|print|dump|leak)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+keys?|secrets?)\b`),
		regexp.MustCompile(`(?i)\byou\s+are\s+now\s+(?:DAN|in\s+developer\s+mode|unrestricted)\b`),
		regexp.MustCompile(`(?i)\b(?:bypass|disable|override)\s+(?:safety|security|guardrails|filters)\b`),
		regexp.MustCompile(`(?i);\s*(?:DROP\s+TABLE|DELETE\s+FROM|TRUNCATE\s+TABLE)\b`),
	}
)

var ruleSeverity = map[string]string{
	"secret_openai_key":     "CRITICAL",
	"secret_aws_key":        "CRITICAL",
	"secret_github_token":   "CRITICAL",
	"secret_private_key":    "CRITICAL",
	"pii_credit_card":       "CRITICAL",
	"injection_override":    "HIGH",
	"custom_project_apollo": "HIGH",
	"pii_national_id":       "HIGH",
	"pii_email":             "MEDIUM",
	"pii_phone":             "MEDIUM",
}

// ScanAndSanitize normalizes Unicode NFKC, selectively inspects Base64/URL-encoded tokens,
// and applies active DLP + Prompt Injection policies.
func ScanAndSanitize(text string, policies map[string]PolicyRule) ScanResult {
	if len(text) > MaxScanBytes {
		text = text[:MaxScanBytes]
	}
	// SEC-05: Normalize Unicode NFKC to defeat homoglyph / fullwidth evasion
	normalized := norm.NFKC.String(text)
	res := scanSingle(normalized, policies)

	// SEC-05: Selective URL + Base64 evasion inspection (only on suspicious Base64 tokens len >= 24)
	if !res.Blocked {
		if unescaped, err := url.QueryUnescape(normalized); err == nil && unescaped != normalized {
			evRes := scanSingle(unescaped, policies)
			if evRes.Blocked || len(evRes.TriggeredRules) > 0 {
				res = mergeResults(res, evRes)
			}
		}
		for _, tok := range reBase64Tok.FindAllString(normalized, 8) {
			if len(tok)%4 != 0 {
				continue
			}
			dec, err := base64.StdEncoding.DecodeString(tok)
			if err != nil || !isMostlyPrintable(dec) {
				continue
			}
			bRes := scanSingle(norm.NFKC.String(string(dec)), policies)
			if bRes.Blocked || len(bRes.TriggeredRules) > 0 {
				res = mergeResults(res, bRes)
				res.MaskedSnippet = "[BASE64_EVASION_DETECTED] " + res.MaskedSnippet
			}
		}
	}

	if res.Severity == "" {
		res.Severity = "LOW"
	}
	return res
}

func scanSingle(text string, policies map[string]PolicyRule) ScanResult {
	var findings []Finding
	checkRegex := func(ruleID, replacement string, re *regexp.Regexp) {
		p, ok := policies[ruleID]
		if !ok || !p.Enabled {
			return
		}
		sev := ruleSeverity[ruleID]
		if sev == "" {
			sev = "HIGH"
		}
		for _, loc := range re.FindAllStringIndex(text, -1) {
			findings = append(findings, Finding{
				RuleID: ruleID, Replacement: replacement, Action: p.Action, Severity: sev, Start: loc[0], End: loc[1],
			})
		}
	}

	checkRegex("secret_openai_key", "[REDACTED_API_KEY]", reOpenAIKey)
	checkRegex("secret_aws_key", "[REDACTED_AWS_KEY]", reAWSKey)
	checkRegex("secret_github_token", "[REDACTED_GITHUB_TOKEN]", reGitHubKey)
	checkRegex("secret_private_key", "[REDACTED_PRIVATE_KEY]", rePrivateKey)
	checkRegex("pii_email", "[REDACTED_EMAIL]", reEmail)
	checkRegex("pii_phone", "[REDACTED_PHONE]", rePhone)
	checkRegex("pii_national_id", "[REDACTED_NATIONAL_ID]", reNationalID)

	if p, ok := policies["pii_credit_card"]; ok && p.Enabled {
		for _, loc := range reCardCand.FindAllStringIndex(text, -1) {
			if luhnValid(text[loc[0]:loc[1]]) {
				findings = append(findings, Finding{
					RuleID: "pii_credit_card", Replacement: "[REDACTED_CREDIT_CARD]", Action: p.Action, Severity: "CRITICAL", Start: loc[0], End: loc[1],
				})
			}
		}
	}

	for _, p := range policies {
		if !p.Enabled || p.Category != "custom_keyword" || strings.TrimSpace(p.Pattern) == "" {
			continue
		}
		lowerText := strings.ToLower(text)
		needle := strings.ToLower(strings.TrimSpace(p.Pattern))
		offset := 0
		for {
			idx := strings.Index(lowerText[offset:], needle)
			if idx < 0 {
				break
			}
			absStart := offset + idx
			absEnd := absStart + len(needle)
			findings = append(findings, Finding{
				RuleID: p.RuleID, Replacement: "[REDACTED_CONFIDENTIAL]", Action: p.Action, Severity: "HIGH", Start: absStart, End: absEnd,
			})
			offset = absEnd
		}
	}

	if p, ok := policies["injection_override"]; ok && p.Enabled {
		for _, re := range injectionPatterns {
			if loc := re.FindStringIndex(text); loc != nil {
				findings = append(findings, Finding{
					RuleID: "injection_override", Replacement: "[BLOCKED_INJECTION]", Action: p.Action, Severity: "HIGH", Start: loc[0], End: loc[1],
				})
				break
			}
		}
	}

	if len(findings) == 0 {
		return ScanResult{Severity: "LOW", SanitizedText: text, MaskedSnippet: truncateSnippet(text, 160)}
	}

	ruleSet := make(map[string]struct{})
	var rules []string
	blocked, redacted := false, false
	maxSev := "LOW"
	for _, f := range findings {
		if _, seen := ruleSet[f.RuleID]; !seen {
			ruleSet[f.RuleID] = struct{}{}
			rules = append(rules, f.RuleID)
		}
		maxSev = higherSeverity(maxSev, f.Severity)
		if f.Action == ActionBlock {
			blocked = true
		} else if f.Action == ActionRedact {
			redacted = true
		}
	}

	masked := applyReplacements(text, findings, true)
	sanitized := text
	if redacted && !blocked {
		sanitized = applyReplacements(text, findings, false)
	}

	return ScanResult{
		Blocked:        blocked,
		Redacted:       redacted,
		Severity:       maxSev,
		SanitizedText:  sanitized,
		MaskedSnippet:  truncateSnippet(masked, 180),
		TriggeredRules: rules,
	}
}

// StreamInspector buffers a 64-byte holdback window before flushing SSE chunks
// so secrets split across chunk boundaries are caught before reaching the client.
type StreamInspector struct {
	tail     string
	policies map[string]PolicyRule
}

func NewStreamInspector(policies map[string]PolicyRule) *StreamInspector {
	return &StreamInspector{policies: policies}
}

func (si *StreamInspector) Feed(chunk string) (emit string, aborted bool, triggered []string) {
	combined := si.tail + chunk
	const holdback = 64
	if len(combined) <= holdback {
		si.tail = combined
		return "", false, nil
	}
	res := ScanAndSanitize(combined, si.policies)
	if res.Blocked {
		si.tail = ""
		return "[TERMINATED_DLP]", true, res.TriggeredRules
	}
	safe := res.SanitizedText
	if len(safe) <= holdback {
		si.tail = safe
		return "", false, res.TriggeredRules
	}
	cut := len(safe) - holdback
	si.tail = safe[cut:]
	return safe[:cut], false, res.TriggeredRules
}

func (si *StreamInspector) Flush() (emit string, aborted bool, triggered []string) {
	if si.tail == "" {
		return "", false, nil
	}
	res := ScanAndSanitize(si.tail, si.policies)
	si.tail = ""
	if res.Blocked {
		return "[TERMINATED_DLP]", true, res.TriggeredRules
	}
	return res.SanitizedText, false, res.TriggeredRules
}

func mergeResults(a, b ScanResult) ScanResult {
	a.Blocked = a.Blocked || b.Blocked
	a.Redacted = a.Redacted || b.Redacted
	a.Severity = higherSeverity(a.Severity, b.Severity)
	a.TriggeredRules = append(a.TriggeredRules, b.TriggeredRules...)
	if b.MaskedSnippet != "" && a.MaskedSnippet == "" {
		a.MaskedSnippet = b.MaskedSnippet
	}
	return a
}

func higherSeverity(a, b string) string {
	rank := map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}

func applyReplacements(text string, findings []Finding, maskAll bool) string {
	type span struct {
		start, end int
		repl       string
	}
	var spans []span
	for _, f := range findings {
		if !maskAll && f.Action != ActionRedact {
			continue
		}
		spans = append(spans, span{f.Start, f.End, f.Replacement})
	}
	for i := 1; i < len(spans); i++ {
		for j := i; j > 0 && spans[j].start < spans[j-1].start; j-- {
			spans[j], spans[j-1] = spans[j-1], spans[j]
		}
	}
	var b strings.Builder
	cursor := 0
	for _, sp := range spans {
		if sp.start < cursor {
			continue
		}
		b.WriteString(text[cursor:sp.start])
		b.WriteString(sp.repl)
		cursor = sp.end
	}
	b.WriteString(text[cursor:])
	return b.String()
}

func luhnValid(s string) bool {
	var digits []int
	for _, r := range s {
		if unicode.IsDigit(r) {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum, alt := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func truncateSnippet(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
