package checks

import (
	"context"
	"strings"

	"github.com/fecailabs/quillscan/internal/engine"
)

type AltSvc struct{}

func (AltSvc) Name() string { return "altsvc" }
func (AltSvc) Active() bool { return false }

func advertisesHTTP3(header string) bool {
	if header == "" || strings.EqualFold(strings.TrimSpace(header), "clear") {
		return false
	}
	for _, entry := range strings.Split(header, ",") {
		trimmed := strings.TrimSpace(entry)
		eq := strings.Index(trimmed, "=")
		if eq <= 0 {
			continue
		}
		proto := strings.TrimSpace(trimmed[:eq])
		if proto == "h3" || strings.HasPrefix(proto, "h3-") {
			return true
		}
	}
	return false
}

func (AltSvc) Run(_ context.Context, t *engine.Target) []engine.Finding {
	header := ""
	if t.Header != nil {
		header = t.Header.Get("Alt-Svc")
	}
	if !advertisesHTTP3(header) {
		return nil
	}
	return []engine.Finding{{
		Check:    "altsvc",
		Severity: engine.Info,
		Title:    "HTTP/3 advertised (test downgrade desync)",
		URL:      t.URL,
		Detail:   "Alt-Svc advertises HTTP/3: " + header,
	}}
}
