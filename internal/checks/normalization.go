package checks

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/fecailabs/quillscan/internal/engine"
)

var asciiToSource = map[rune]rune{
	'<': '＜', '>': '＞', '"': '＂', '\'': '＇',
	'/': '／', '(': '（', ')': '）', '=': '＝',
}

var sourceToASCII = func() map[rune]rune {
	m := make(map[rune]rune, len(asciiToSource))
	for a, s := range asciiToSource {
		m[s] = a
	}
	return m
}()

func mangle(s string) string {
	var b strings.Builder
	for _, r := range s {
		if src, ok := asciiToSource[r]; ok {
			b.WriteRune(src)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeForm(s string) string {
	var b strings.Builder
	for _, r := range s {
		if a, ok := sourceToASCII[r]; ok {
			b.WriteRune(a)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type Normalization struct{}

func (Normalization) Name() string { return "normalization" }
func (Normalization) Active() bool { return true }

func (Normalization) Run(ctx context.Context, t *engine.Target) []engine.Finding {
	u, err := url.Parse(t.URL)
	if err != nil {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	param := ""
	for k := range q {
		param = k
		break
	}
	payload := mangle("<x>")
	q.Set(param, payload)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	client := t.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil
	}
	normalized := normalizeForm(payload)
	text := string(body)
	if normalized != payload && strings.Contains(text, normalized) && !strings.Contains(text, payload) {
		return []engine.Finding{{
			Check:    "normalization",
			Severity: engine.High,
			Title:    "Charset normalization filter bypass",
			URL:      t.URL,
			Detail:   "Parameter " + param + " was normalized server-side (fullwidth to ASCII) and reflected, bypassing raw-input filters.",
		}}
	}
	return nil
}
