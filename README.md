# PortLens

[![Go Reference](https://pkg.go.dev/badge/github.com/Sakibpedia/portlens.svg)](https://pkg.go.dev/github.com/Sakibpedia/portlens)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> A small, fast, dependency-free TCP port scanner with service banner grabbing and risk triage.
> Part of the [**AI Security Lab**](https://github.com/Sakibpedia/ai-security-lab) collection.

PortLens is what a port scanner looks like when you strip away the bloat: one binary, standard library only, bounded concurrency, structured output, and a risk layer that turns "open port 6379" into "high — unauthenticated Redis".

## Features

- **Bounded concurrency** — a worker pool, never one goroutine per port.
- **Context-aware** — cancellation propagates into every dial.
- **Port specs** — `22,80,443`, `1-1024`, or combinations with automatic deduplication.
- **CIDR expansion** — IPv4 ranges up to `/16`, with a guard against accidental huge ranges.
- **Banner grabbing** — reads up to 256 bytes and strips control characters.
- **Risk triage** — maps ports and banners to `low` / `medium` / `high`.
- **Three output formats** — human text, JSON, and CSV (CI-friendly).
- **Fully tested** — real local TCP listeners, no mocking, no external network.

## Install

```bash
go install github.com/Sakibpedia/portlens/cmd/portlens@latest
```

Or from source:

```bash
git clone https://github.com/Sakibpedia/portlens.git
cd portlens
go build -o portlens ./cmd/portlens
```

## Usage

```bash
# Common ports on localhost
portlens -hosts 127.0.0.1 -ports 22,80,443

# A range, with banners, across a small subnet
portlens -cidr 192.168.1.0/29 -ports 1-1024 -banner -workers 128

# Only high-risk findings, as JSON for another tool
portlens -hosts 10.0.0.5 -ports 1-65535 -min-risk high -format json

# CSV for a spreadsheet
portlens -hosts scanme.nmap.org -ports 21,22,80,443 -format csv
```

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `-hosts` | `127.0.0.1` | Comma-separated hosts |
| `-cidr` | — | IPv4 CIDR to expand (up to `/16`) |
| `-ports` | `22,80,443` | Port list and/or ranges |
| `-workers` | `64` | Max concurrent connections (capped at 512) |
| `-timeout` | `500ms` | Per-connection and banner timeout |
| `-banner` | `false` | Grab service banners |
| `-format` | `text` | `text`, `json` or `csv` |
| `-min-risk` | `low` | Hide findings below this level |

> Only scan systems you own or have explicit written permission to test.
> See [SECURITY.md](SECURITY.md).

## Library usage

```go
import (
    "context"
    "github.com/Sakibpedia/portlens/internal/risk"
    "github.com/Sakibpedia/portlens/internal/scan"
)

ports, _ := scan.ParsePorts("22,80,6379")
results := scan.ScanHost(context.Background(), "127.0.0.1", ports, scan.Config{
    Workers: 32,
    GrabBanner: true,
})
for _, r := range results {
    if r.Open {
        fmt.Printf("%d %s\n", r.Port, risk.Score(r.Port, r.Banner))
    }
}
```

## Testing

```bash
go test ./...
go test -race ./...
```

Tests bind real loopback sockets, so no network access or third-party fixture is required.

## Project layout

```
portlens/
├── cmd/portlens/main.go      CLI
├── internal/scan/scan.go     scanner, port/CIDR parsing
├── internal/risk/risk.go     risk triage
└── .github/workflows/ci.yml  test + vet + build
```

## License

MIT © S M Nazmuz Sakib (2026).
