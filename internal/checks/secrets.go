package checks

import (
	"context"
	"regexp"

	"github.com/fecailabs/quillscan/internal/engine"
)

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"aws-access-key-id", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github-token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{"stripe-secret-key", regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{24,}\b`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{"private-key-block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
}

type Secrets struct{}

func (Secrets) Name() string { return "secrets" }
func (Secrets) Active() bool { return false }

func (Secrets) Run(_ context.Context, t *engine.Target) []engine.Finding {
	var findings []engine.Finding
	for _, p := range secretPatterns {
		if p.re.MatchString(t.Body) {
			findings = append(findings, engine.Finding{
				Check:    "secrets",
				Severity: engine.High,
				Title:    "Leaked " + p.name,
				URL:      t.URL,
				Detail:   "A credential matching the " + p.name + " pattern was found in the response body.",
			})
		}
	}
	return findings
}
