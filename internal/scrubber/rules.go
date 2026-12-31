package scrubber

import (
	"math"
	"regexp"
	"strings"
	"unicode"
)

// RedactedPlaceholder is the replacement string written for redacted leaf values.
const RedactedPlaceholder = "[REDACTED]"

var keyNormalizer = strings.NewReplacer("-", "_", ".", "_")

var builtinExactSecretKeys = map[string]struct{}{
	"password":          {},
	"passwd":            {},
	"passphrase":        {},
	"secret":            {},
	"secret_key":        {},
	"secret_string":     {},
	"secret_binary":     {},
	"secret_value":      {},
	"client_secret":     {},
	"shared_secret":     {},
	"token":             {},
	"auth_token":        {},
	"access_token":      {},
	"refresh_token":     {},
	"session_token":     {},
	"api_token":         {},
	"bearer_token":      {},
	"private_key":       {},
	"private_key_pem":   {},
	"private_key_openssh": {},
	"private_key_pkcs8": {},
	"api_key":           {},
	"access_key":        {},
	"secret_access_key": {},
	"connection_string": {},
}

var builtinSecretKeySuffixes = []string{
	"_password",
	"_passwd",
	"_passphrase",
	"_secret",
	"_secret_key",
	"_token",
	"_private_key",
	"_api_key",
	"_access_key",
	"_connection_string",
}

var (
	rePEMPrivateKey      = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----`)
	reAWSAccessKeyID     = regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)
	reGitHubClassicToken = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b`)
	reGitHubFineToken    = regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,255}\b`)
	reGitLabPAT          = regexp.MustCompile(`\bglpat-[A-Za-z0-9\-_]{20,}(?:[^0-9A-Za-z\-_]|$)`)
	reSlackToken         = regexp.MustCompile(`\bxox(?:b|p|a|r|s)-[0-9A-Za-z\-]{10,}(?:[^0-9A-Za-z\-_]|$)`)
	reGoogleAPIKey       = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}(?:[^0-9A-Za-z\-_]|$)`)
	reStripeKey          = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b`)
	reOpenAIAnthropicKey = regexp.MustCompile(`\bsk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9\-_]{32,}(?:[^0-9A-Za-z\-_]|$)`)
	reJWT                = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	reCredentialedURI    = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:([^/\s@]+)@[^\s]+`)
	reConnStringSecret   = regexp.MustCompile(`(?i)(?:AccountKey|SharedAccessSignature|SharedAccessKey|Password|Pwd)\s*=\s*([^;\s]{6,})`)
	reBearerToken        = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*`)
	reBasicAuth          = regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}`)

	reUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reAWSHexID = regexp.MustCompile(`^[a-z]{2,10}-[0-9a-f]{8,17}$`)
)

func isNormalizedASCIIKey(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func normalizeKey(key string) string {
	if isNormalizedASCIIKey(key) {
		return key
	}
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	replaced := keyNormalizer.Replace(trimmed)
	runes := []rune(replaced)
	var b strings.Builder
	b.Grow(len(replaced) + 4)
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			hasNextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && hasNextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func isBuiltinSensitiveKey(key string) bool {
	return isBuiltinSensitiveNormalizedKey(normalizeKey(key))
}

func isBuiltinSensitiveNormalizedKey(norm string) bool {
	if norm == "" {
		return false
	}
	if _, ok := builtinExactSecretKeys[norm]; ok {
		return true
	}
	for _, suffix := range builtinSecretKeySuffixes {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func containsASCIIFold(s, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	firstLower := lowerNeedle[0]
	firstUpper := firstLower
	if firstLower >= 'a' && firstLower <= 'z' {
		firstUpper = firstLower - ('a' - 'A')
	}
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c != firstLower && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func hasPrefixASCIIFold(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func hasUnredactedSubmatch(re *regexp.Regexp, s string, trimQuotes bool) bool {
	for rem := s; len(rem) > 0; {
		loc := re.FindStringSubmatchIndex(rem)
		if loc == nil {
			return false
		}
		if len(loc) >= 4 && loc[2] >= 0 && loc[3] >= 0 {
			group := rem[loc[2]:loc[3]]
			if trimQuotes {
				group = strings.Trim(group, "\"'")
			}
			if group != RedactedPlaceholder {
				return true
			}
		}
		end := loc[1]
		if end <= 0 {
			end = 1
		}
		rem = rem[end:]
	}
	return false
}

func isKnownSecretPattern(s string) bool {
	n := len(s)
	if n >= 27 && strings.Contains(s, "-----BEGIN") && rePEMPrivateKey.MatchString(s) {
		return true
	}
	if n >= 20 && (strings.Contains(s, "AKIA") || strings.Contains(s, "ASIA") || strings.Contains(s, "ABIA") || strings.Contains(s, "ACCA")) && reAWSAccessKeyID.MatchString(s) {
		return true
	}
	if n >= 40 && strings.Contains(s, "gh") && reGitHubClassicToken.MatchString(s) {
		return true
	}
	if n >= 33 && strings.Contains(s, "github_pat_") && reGitHubFineToken.MatchString(s) {
		return true
	}
	if n >= 26 && strings.Contains(s, "glpat-") && reGitLabPAT.MatchString(s) {
		return true
	}
	if n >= 15 && strings.Contains(s, "xox") && reSlackToken.MatchString(s) {
		return true
	}
	if n >= 39 && strings.Contains(s, "AIza") && reGoogleAPIKey.MatchString(s) {
		return true
	}
	if n >= 28 && (strings.Contains(s, "_live_") || strings.Contains(s, "_test_")) && reStripeKey.MatchString(s) {
		return true
	}
	if n >= 35 && strings.Contains(s, "sk-") && reOpenAIAnthropicKey.MatchString(s) {
		return true
	}
	if n >= 38 && strings.Contains(s, "eyJ") && reJWT.MatchString(s) {
		return true
	}
	if n >= 27 && containsASCIIFold(s, "bearer") && reBearerToken.MatchString(s) {
		return true
	}
	if n >= 18 && containsASCIIFold(s, "basic") && reBasicAuth.MatchString(s) {
		return true
	}
	if n >= 8 && strings.Contains(s, "://") && strings.IndexByte(s, '@') >= 0 && hasUnredactedSubmatch(reCredentialedURI, s, false) {
		return true
	}
	if n >= 10 && strings.Contains(s, "=") && hasUnredactedSubmatch(reConnStringSecret, s, true) {
		return true
	}
	return false
}

func isHighEntropySecret(s string) bool {
	if len(s) < 32 || len(s) > 16384 || s == RedactedPlaceholder {
		return false
	}

	var hasUpper, hasLower, hasDigit bool
	slashCount := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '/':
			slashCount++
			if slashCount >= 3 {
				return false
			}
		case c == '+' || c == '=' || c == '_' || c == '-':
		default:
			return false
		}
	}
	if !hasUpper || !hasLower || !hasDigit {
		return false
	}
	if hasStructuralPrefixOrFormat(s) {
		return false
	}
	return shannonEntropy(s) >= 4.3
}

func hasStructuralPrefixOrFormat(s string) bool {
	if strings.HasPrefix(s, "/") {
		return true
	}
	if hasPrefixASCIIFold(s, "arn:") ||
		hasPrefixASCIIFold(s, "projects/") ||
		hasPrefixASCIIFold(s, "organizations/") ||
		hasPrefixASCIIFold(s, "folders/") ||
		hasPrefixASCIIFold(s, "billingaccounts/") ||
		hasPrefixASCIIFold(s, "http://") ||
		hasPrefixASCIIFold(s, "https://") {
		return true
	}
	if (len(s) == 36 && reUUID.MatchString(s)) || (len(s) >= 11 && len(s) <= 28 && reAWSHexID.MatchString(s)) {
		return true
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var entropy float64
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isSecretStringValue(s string) bool {
	if s == "" || s == RedactedPlaceholder {
		return false
	}
	if isKnownSecretPattern(s) {
		return true
	}
	return isHighEntropySecret(s)
}
