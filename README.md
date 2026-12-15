# quillscan

**A modern web attack-surface scanner for authorized security testing.**

quillscan is a single, concurrent scanning engine with a pluggable check registry. It focuses on attack surface that mainstream scanners under-cover: HTTP/3 downgrade exposure, Server-Sent Events, GraphQL, leaked secrets, and charset-normalization filter bypass. Point it at one or many URLs; passive checks run on the fetched response, and active checks (opt-in) send targeted probes. It is the standalone engine of the same family as the Burp suite **hexquill** and the Caido suite **quillrig**, sharing their detection approach.

| | |
| --- | --- |
| **Language** | Go |
| **Dependencies** | standard library only |
| **Model** | one engine, pluggable checks, concurrent across targets |

## Checks

| Check | Mode | What it reports |
| --- | --- | --- |
| `altsvc` | passive | HTTP/3 advertised via `Alt-Svc` (downgrade-desync surface) |
| `sse` | passive | Server-Sent Events endpoints and cross-origin-readable streams |
| `graphql` | passive | GraphQL endpoints and enabled schema introspection |
| `secrets` | passive | Leaked credentials (AWS, GitHub, Google, Slack, Stripe, JWT, private keys) |
| `normalization` | active | Charset/Unicode normalization filter bypass on reflected parameters |

## Build

```bash
go build -o quillscan ./cmd/quillscan
```

## Usage

```bash
quillscan https://target.example/ https://target.example/graphql
quillscan -active "https://target.example/search?q=test"
quillscan -active -json -concurrency 16 https://target.example/
```

Flags:

- `-active` run active checks that send probes (off by default)
- `-json` emit findings as JSON
- `-concurrency N` worker count (default 8)

## Test

```bash
go test ./...
```

The suite includes per-check unit tests and a live `httptest` integration test that stands up five vulnerable endpoints and asserts every check fires end to end.

## Extending

Implement `engine.Check` (`Name`, `Active`, `Run`) in `internal/checks`, add it to `checks.Default()`, and it participates in the concurrent run. Keep detection logic pure and unit-tested.

## Layout

```
quillscan/
├── cmd/quillscan/         CLI
└── internal/
    ├── engine/            Check interface, registry, concurrent runner
    ├── httpx/             HTTP fetch layer
    └── checks/            altsvc, sse, graphql, secrets, normalization
```

## License

Released under the [MIT License](LICENSE).

## Legal

For use only against targets you are authorized to test.
