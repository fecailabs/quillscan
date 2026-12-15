package checks

import (
	"context"
	"strings"

	"github.com/fecailabs/quillscan/internal/engine"
)

type GraphQL struct{}

func (GraphQL) Name() string { return "graphql" }
func (GraphQL) Active() bool { return false }

func (GraphQL) Run(_ context.Context, t *engine.Target) []engine.Finding {
	isEndpoint := strings.Contains(strings.ToLower(t.URL), "graphql") ||
		strings.Contains(t.Body, "\"__schema\"") || strings.Contains(t.Body, "\"queryType\"")
	if !isEndpoint {
		return nil
	}
	findings := []engine.Finding{{
		Check:    "graphql",
		Severity: engine.Info,
		Title:    "GraphQL endpoint",
		URL:      t.URL,
		Detail:   "GraphQL detected; test field- and object-level authorization per role.",
	}}
	if strings.Contains(t.Body, "\"__schema\"") || strings.Contains(t.Body, "\"queryType\"") {
		findings = append(findings, engine.Finding{
			Check:    "graphql",
			Severity: engine.Medium,
			Title:    "GraphQL introspection enabled",
			URL:      t.URL,
			Detail:   "The endpoint returned schema introspection data; disable it in production.",
		})
	}
	return findings
}
