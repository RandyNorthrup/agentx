package security

import "regexp"

type secretRule struct {
	kind string
	re   *regexp.Regexp
}

// secretRules catch high-confidence credential literals accidentally pasted into plaintext chat.
var secretRules = []secretRule{
	{kind: "pem_private_key", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{kind: "aws_access_key", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{kind: "github_pat", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b`)},
	{kind: "github_fine_grained_pat", re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{kind: "api_secret_key", re: regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b`)},
	{kind: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`)},
	{kind: "agentx_bearer_token", re: regexp.MustCompile(`\bagx_(?:adm|agt)_[A-Za-z0-9_-]{20,}\b`)},
}

// DetectSecretLiteral checks whether plaintext chat content appears to contain a raw credential.
func DetectSecretLiteral(text string) (kind string, found bool) {
	for _, rule := range secretRules {
		if rule.re.MatchString(text) {
			return rule.kind, true
		}
	}
	return "", false
}
