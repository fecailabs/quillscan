package checks

import (
	"context"
	"net/http"
	"testing"

	"github.com/fecailabs/quillscan/internal/engine"
)

func targetWith(header http.Header, body, url string) *engine.Target {
	return &engine.Target{URL: url, Header: header, Body: body}
}

func TestAltSvcDetectsHTTP3(t *testing.T) {
	if !advertisesHTTP3(`h3=":443"; ma=86400`) {
		t.Fatal("expected h3 detection")
	}
	if advertisesHTTP3(`h2=":443"`) {
		t.Fatal("did not expect h2 to match")
	}
	h := http.Header{}
	h.Set("Alt-Svc", `h3=":443"`)
	if len(AltSvc{}.Run(context.Background(), targetWith(h, "", "https://x/"))) != 1 {
		t.Fatal("expected one finding")
	}
}

func TestSSEFlagsCrossOrigin(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "text/event-stream")
	h.Set("Access-Control-Allow-Origin", "*")
	findings := SSE{}.Run(context.Background(), targetWith(h, "", "https://x/stream"))
	if len(findings) != 2 {
		t.Fatalf("expected endpoint + cross-origin findings, got %d", len(findings))
	}
}

func TestGraphQLIntrospection(t *testing.T) {
	body := `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`
	findings := GraphQL{}.Run(context.Background(), targetWith(http.Header{}, body, "https://x/graphql"))
	if len(findings) != 2 {
		t.Fatalf("expected endpoint + introspection, got %d", len(findings))
	}
}

func TestSecretsDetectsKeys(t *testing.T) {
	body := "token AKIAIOSFODNN7EXAMPLE and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEFghiJKLmnopQRS"
	findings := Secrets{}.Run(context.Background(), targetWith(http.Header{}, body, "https://x/"))
	if len(findings) < 2 {
		t.Fatalf("expected at least two secrets, got %d", len(findings))
	}
}

func TestMangleNormalizeRoundTrip(t *testing.T) {
	if normalizeForm(mangle("<x>")) != "<x>" {
		t.Fatal("normalizeForm must invert mangle")
	}
	if mangle("<x>") == "<x>" {
		t.Fatal("mangle must change the payload")
	}
}
