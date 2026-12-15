package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/fecailabs/quillscan/internal/checks"
	"github.com/fecailabs/quillscan/internal/engine"
	"github.com/fecailabs/quillscan/internal/httpx"
)

func main() {
	active := flag.Bool("active", false, "enable active checks that send probes")
	asJSON := flag.Bool("json", false, "emit findings as JSON")
	concurrency := flag.Int("concurrency", 8, "number of concurrent workers")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "quillscan: modern web attack-surface scanner")
		fmt.Fprintln(os.Stderr, "usage: quillscan [flags] <url> [url...]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	ctx := context.Background()
	client := httpx.NewClient()
	var targets []*engine.Target
	for _, url := range flag.Args() {
		target, err := httpx.Fetch(ctx, client, url)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fetch %s: %v\n", url, err)
			continue
		}
		targets = append(targets, target)
	}

	findings := engine.Run(ctx, checks.Default(), targets, *active, *concurrency)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(findings)
	} else {
		for _, f := range findings {
			fmt.Printf("[%-8s] %-14s %s\n              %s\n", f.Severity, f.Check, f.URL, f.Title)
		}
		fmt.Printf("\n%d finding(s)\n", len(findings))
	}
}
