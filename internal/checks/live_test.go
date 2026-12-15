package checks_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fecailabs/quillscan/internal/checks"
	"github.com/fecailabs/quillscan/internal/engine"
	"github.com/fecailabs/quillscan/internal/httpx"
)

func normalize(s string) string {
	r := strings.NewReplacer("＜", "<", "＞", ">", "／", "/", "＝", "=", "（", "(", "）", ")", "＂", "\"", "＇", "'")
	return r.Replace(s)
}

func newServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/altsvc", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		fmt.Fprint(w, "data: hi\n\n")
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
	})
	mux.HandleFunc("/leak", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "config: AKIAIOSFODNN7EXAMPLE")
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html>results for %s</html>", normalize(r.URL.Query().Get("q")))
	})
	return httptest.NewServer(mux)
}

func TestLiveScanAcrossEndpoints(t *testing.T) {
	server := newServer()
	defer server.Close()

	ctx := context.Background()
	client := server.Client()
	paths := []string{"/altsvc", "/stream", "/graphql", "/leak", "/search?q=test"}
	var targets []*engine.Target
	for _, p := range paths {
		target, err := httpx.Fetch(ctx, client, server.URL+p)
		if err != nil {
			t.Fatalf("fetch %s: %v", p, err)
		}
		targets = append(targets, target)
	}

	findings := engine.Run(ctx, checks.Default(), targets, true, 4)

	want := map[string]bool{
		"HTTP/3 advertised (test downgrade desync)": false,
		"SSE stream readable cross-origin":          false,
		"GraphQL introspection enabled":             false,
		"Leaked aws-access-key-id":                  false,
		"Charset normalization filter bypass":       false,
	}
	for _, f := range findings {
		if _, ok := want[f.Title]; ok {
			want[f.Title] = true
		}
	}
	for title, seen := range want {
		if !seen {
			t.Errorf("expected finding not produced: %s", title)
		}
	}
}
