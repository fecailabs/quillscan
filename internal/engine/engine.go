package engine

import (
	"context"
	"net/http"
	"sort"
	"sync"
)

type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	URL      string   `json:"url"`
	Detail   string   `json:"detail"`
}

type Target struct {
	URL    string
	Client *http.Client
	Status int
	Header http.Header
	Body   string
}

func (t *Target) ContentType() string {
	if t.Header == nil {
		return ""
	}
	return t.Header.Get("Content-Type")
}

type Check interface {
	Name() string
	Active() bool
	Run(ctx context.Context, target *Target) []Finding
}

type Registry struct {
	checks []Check
}

func NewRegistry(checks ...Check) *Registry {
	return &Registry{checks: checks}
}

func (r *Registry) Checks() []Check {
	return r.checks
}

func severityRank(s Severity) int {
	switch s {
	case Critical:
		return 5
	case High:
		return 4
	case Medium:
		return 3
	case Low:
		return 2
	default:
		return 1
	}
}

func Run(ctx context.Context, registry *Registry, targets []*Target, includeActive bool, concurrency int) []Finding {
	if concurrency < 1 {
		concurrency = 1
	}
	type job struct {
		target *Target
		check  Check
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var findings []Finding
	var wg sync.WaitGroup

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if j.check.Active() && !includeActive {
					continue
				}
				for _, f := range j.check.Run(ctx, j.target) {
					mu.Lock()
					findings = append(findings, f)
					mu.Unlock()
				}
			}
		}()
	}

	for _, target := range targets {
		for _, check := range registry.Checks() {
			jobs <- job{target: target, check: check}
		}
	}
	close(jobs)
	wg.Wait()

	sort.SliceStable(findings, func(i, k int) bool {
		if findings[i].URL != findings[k].URL {
			return findings[i].URL < findings[k].URL
		}
		return severityRank(findings[i].Severity) > severityRank(findings[k].Severity)
	})
	return findings
}
