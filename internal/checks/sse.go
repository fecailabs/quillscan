package checks

import (
	"context"
	"strings"

	"github.com/fecailabs/quillscan/internal/engine"
)

type SSE struct{}

func (SSE) Name() string { return "sse" }
func (SSE) Active() bool { return false }

func (SSE) Run(_ context.Context, t *engine.Target) []engine.Finding {
	if !strings.Contains(strings.ToLower(t.ContentType()), "text/event-stream") {
		return nil
	}
	findings := []engine.Finding{{
		Check:    "sse",
		Severity: engine.Info,
		Title:    "Server-Sent Events endpoint",
		URL:      t.URL,
		Detail:   "Response is text/event-stream; test authorization and reflected input.",
	}}
	if t.Header != nil && strings.TrimSpace(t.Header.Get("Access-Control-Allow-Origin")) == "*" {
		findings = append(findings, engine.Finding{
			Check:    "sse",
			Severity: engine.Medium,
			Title:    "SSE stream readable cross-origin",
			URL:      t.URL,
			Detail:   "Access-Control-Allow-Origin: * lets any origin read the stream via EventSource.",
		})
	}
	return findings
}
