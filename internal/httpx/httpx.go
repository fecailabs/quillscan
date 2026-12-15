package httpx

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/fecailabs/quillscan/internal/engine"
)

func NewClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

func Fetch(ctx context.Context, client *http.Client, url string) (*engine.Target, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return &engine.Target{
		URL:    url,
		Client: client,
		Status: resp.StatusCode,
		Header: resp.Header,
		Body:   string(body),
	}, nil
}
