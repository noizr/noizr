// Package redact masks credentials in security events, so that they are neither
// stored nor sent to an AI provider.
package redact

import (
	"regexp"

	"noizr/pkg/models"
)

const mask = "***"

const secretWord = `(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)`

// The first group of each pattern is kept, the rest is masked
var patterns = []*regexp.Regexp{
	// Authorization headers
	regexp.MustCompile(`(?i)(\b(?:bearer|basic)\s+)[a-z0-9._~+/=-]{8,}`),
	// --password value
	regexp.MustCompile(`(?i)(\s--?[\w-]*(?:` + secretWord + `|pass)\s+)(?:"[^"]*"|'[^']*'|[^\s-]\S*)`),
	// DB_PASSWORD=value, "token": "value"
	regexp.MustCompile(`(?i)([\w.-]*` + secretWord + `[\w.-]*["']?(?:=|:\s*))(?:\*{3}|"[^"]*"|'[^']*'|[^\s,;&)"']+)`),
	// mysql -pvalue
	regexp.MustCompile(`(\b(?:mysql|mariadb|sshpass)\S*(?:\s[^|;&]*?)?\s-p\s?)[^\s-]\S*`),
	// curl -u user:value
	regexp.MustCompile(`(\s(?:-u|--user)[ =]?[^\s:=]+:)\S+`),
	// Well-known token formats
	regexp.MustCompile(`()\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_\w{20,}|github_pat_\w{20,}|glpat-[\w-]{20,}|sk-[\w-]{20,}|xox[abeoprs]-[\w-]{10,}|AIza[\w-]{35}|eyJ[\w-]{8,}\.[\w-]+\.[\w-]*)`),
	regexp.MustCompile(`(-----BEGIN [A-Z ]*PRIVATE KEY-----)[^-]*`),
}

// userinfo matches scheme://user:password@
var userinfo = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]*:)[^@/\s]+@`)

// String masks the credentials it recognizes in s
func String(s string) string {
	s = userinfo.ReplaceAllString(s, "${1}"+mask+"@")
	for _, pattern := range patterns {
		s = pattern.ReplaceAllString(s, "${1}"+mask)
	}
	return s
}

// Event masks the credentials in the text of an event
func Event(event *models.FalcoEvent) {
	event.Output = String(event.Output)
	for name, value := range event.OutputFields {
		if text, ok := value.(string); ok {
			event.OutputFields[name] = String(text)
		}
	}
}
