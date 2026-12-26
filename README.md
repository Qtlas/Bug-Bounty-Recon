<div align="center">

<div>
<img src="assets/aesthetic_banner.jpeg" alt="BugBounty-recon" width="100%">
</div>

<p>
  <img src="https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go&logoColor=white" alt="Go 1.25+">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <img src="https://img.shields.io/badge/platform-Linux-333" alt="Linux">
  <img src="https://img.shields.io/badge/PRs-welcome-2ea043" alt="PRs welcome">
</p>

<strong>A modular bug bounty recon tool.</strong><br>
<sub>Orchestrates best-in-class open-source tools into one dependency-aware pipeline.</sub>
</div>

---

> [!WARNING]
> **Authorized use only.** Run this only against assets you own or are explicitly
> permitted to test (for example, targets within the scope of a bug bounty program
> or a signed engagement). You are responsible for complying with all applicable
> laws and program rules.

A modular reconnaissance tool for bug bounty, written in **Go**. It orchestrates
roughly 14 recon stages (subdomain enumeration, resolution, live hosts, URLs, JS
analysis, ports, takeover, OSINT, and more) as a **parallel pipeline** driven by
a dependency graph. It contains no scanning logic of its own: it drives proven
**third-party tools** (subfinder, puredns, httpx, naabu, and others) and
aggregates and categorizes their output. Every external command goes through one
wrapper, and each stage **warns and continues** when a tool, API key, or input
file is missing rather than aborting the whole run.

Two interfaces share **100% of the same core code**:

- **`recon-cli`**: a standalone command line (`scan`, `run`, `status`, `quit`,
  `report`, `doctor`).
- **`recon-mcp`**: an MCP server (stdio) that exposes each module as a tool, so an
  agent can drive the recon.

## Pipeline

```
   passive (M1) ─┐
activebrute (M2) ─┤
      tlsx (M12) ─┼─► merge+resolve ─► alive (M5) ─┬─► originip (M4)
     infra (M3) ─┬┘      (all_subs)       (httpx)   ├─► vhost (M6)°
                 └─► portscan (M11)                 ├─► urldiscovery (M7) ─► jsanalysis (M8)
                                                    │                     └► paramdiscover (M15)°
githubintel (M10)   cloudenum (M14)                 └─► dirbrute (M9)°
     (independent, start immediately)        takeover (M13) ◄ merge+resolve
                                             osintdork (MB)° ◄ M5 + M7
```

<sub>`°` marks an **opt-in** module, excluded from the default scan (see
[Opt-in modules](#opt-in-modules)).</sub>

Parallelism works at three levels: independent branches of the graph run
together, each module parallelizes its own sources, and every external command
receives its `-t threads` setting.

| Level | What runs in parallel |
|:--|:--|
| **Pipeline** | independent branches of the dependency graph run together |
| **Module** | a module's independent steps run together |
| **Command** | each external tool uses its own thread flag |

> [!NOTE]
> A module with **no input** (because an upstream module produced nothing) is
> **skipped, not failed**, and downstream modules keep running.

## Installation

```sh
git clone https://github.com/Qtlas/BugBounty-recon.git
cd BugBounty-recon
go build -o recon-cli ./cmd/recon-cli
go build -o recon-mcp ./cmd/recon-mcp

./install.sh          # install the external tools (any Linux distro)
./recon-cli doctor    # check which tools are on your PATH
```

`install.sh` uses `go install` for Go-based tools and your system package manager
(apt / dnf / pacman / zypper / apk) for the rest, with build and clone fallbacks.
Anything it cannot install automatically is listed at the end.

*Optional* API keys (GitHub, Shodan, ProjectDiscovery Cloud) enable extra
sources; without them the matching steps are simply skipped.

## Quick start

```sh
cp recon.config.example.yaml recon.config.yaml   # recon.config.yaml is git-ignored
$EDITOR recon.config.yaml                         # domain, wordlists, resolvers, API keys
./recon-cli scan --config recon.config.yaml       # full pipeline, multithreaded
```

While a scan runs, type `status` or `quit` followed by Enter. Results land in
`output_dir` (`all_subs.txt`, `alive_subs.txt`, `all_urls.txt`,
`tech_stack.json`, and so on) and are aggregated into `recon.json`,
`functionality_map.json` and `findings.md`.

## Commands

| Command | Purpose |
|---|---|
| `scan [--modules a,b] [-r N] [--no-canary]` | Run the full pipeline (or a subset) multithreaded |
| `run <module> [--domain ...] [--subs-file ...]` | Run a single module in isolation (debugging) |
| `status` | Whether a scan is running, modules started or remaining, elapsed time |
| `quit` | Stop a running scan cleanly (SIGTERM through the lock file) |
| `report` | Regenerate `recon.json`, `functionality_map.json` and `findings.md` |
| `doctor` | Check external binaries on PATH |
| `version` | Git revision and build toolchain of the binary |

Every command accepts `--config` (default `recon.config.yaml`). `status` and
`quit` also work **from another terminal** (for scans started under `nohup` or
`tmux`): they read the `<output_dir>/scan.lock` lock file. Stopping a scan
cancels all in-flight commands cleanly; modules that had not started are marked
interrupted.

## Modules

| ID | Module | Purpose | Tools | Depends on |
|----|--------|---------|-------|------------|
| M1 | `passive` | Passive subdomains | crt.sh, subfinder, assetfinder, findomain, amass* | none |
| M2 | `activebrute` | DNS bruteforce and permutations | puredns, gotator, ffuf* | M1 |
| M3 | `infra` | ASN, CIDR, IPs, reverse DNS, TLD | asnmap, mapcidr, dnsx, metabigor | none |
| M12 | `tlsx` | Subdomains from TLS cert SAN/CN | tlsx | M3 |
| merge | `merge_resolve` | Merge and dedup into `all_subs.txt` | (pure Go) | M2, M3, M12 |
| M5 | `alive` | Live hosts, fingerprint, screenshots | httpx, whatweb, webanalyze, gowitness | merge_resolve |
| M4 | `originip` | Origin IP behind CDN/WAF | favUp, originiphunter, analyticsrelationships | M5 |
| M6° | `vhost` | Virtual-host fuzzing per IP | ffuf, hosthunter | M5 |
| M7 | `urldiscovery` | URLs and categorization (js/api/admin/idor) | waymore (plus waybackurls/gau/katana*) | M5 |
| M8 | `jsanalysis` | Secrets and endpoints in JS | subjs, jsleak, lazyegg, trufflehog | M7 |
| M9° | `dirbrute` | Directory bruteforce | dirsearch or feroxbuster*, bfac | M5 |
| M10 | `githubintel` | GitHub and GitLab leaks | GitDorker, trufflehog, metafinder, git-wild-hunt, gitleaks | none |
| M14 | `cloudenum` | Public cloud buckets (S3/Azure/GCP) | cloud_enum, s3scanner | none |
| M11 | `portscan` | Ports and services | naabu, nmap | M3 |
| M13 | `takeover` | Subdomain takeover | subzy, dnsx | merge_resolve |
| MB° | `osintdork` | Google dorking (via DuckDuckGo HTML) | (direct HTTP) | M5, M7 |
| M15° | `paramdiscover` | Hidden HTTP parameters | arjun | M7 |

<sub>`°` marks an opt-in module (see below). `*` marks optional or conditional
tools: amass when `modules.deep_passive`, ffuf as a wildcard-DNS fallback (M2),
feroxbuster when `modules.fast_dirbrute`, extra URL sources when
`modules.extra_url_sources`.</sub>

### Opt-in modules

`vhost`, `dirbrute`, `osintdork` and `paramdiscover` are **excluded from the
default scan**. They are either active and noisy (vhost, dirbrute,
paramdiscover) or fragile (osintdork relies on scraping DuckDuckGo HTML). Enable
them in the config (`modules.vhost`, `modules.dirbrute`, `modules.osintdork`,
`modules.paramdiscover`), or run them on demand (`run <module>`, `scan
--modules ...`, or the MCP tool). They remain available at all times; they
simply do not run automatically.

## Configuration

Everything lives in `recon.config.yaml` (see the commented
[`recon.config.example.yaml`](recon.config.example.yaml)). Relative paths are
resolved against the **directory of the config file** rather than the current
working directory, and `~` and `$VAR` are expanded, so the binary runs from
anywhere. The main sections are `scope`, `wordlists`, `resolvers`,
`rate_limits`, `blocking_detection`, `api_keys`, `modules`, `tool_paths` and
`output_dir`.

API keys (`pdcp_api_key` for asnmap, `shodan_api_key` for favUp, `github_token`
for M10) are **never** committed: `recon.config.yaml` and any `*.config.yaml`
are git-ignored.

## Rate limiting (avoiding 403/429)

- **`-r N` / `--rps N`**: a requests-per-second cap passed to each tool through
  its native flag (httpx, ffuf, naabu, dirsearch, feroxbuster, katana, dnsx,
  puredns). `0` means unlimited. Set it durably with `rate_limits.default_rps`,
  or per module with `per_module.<m>.rps`.
- **429 canary** (on by default for `scan`): continuously probes the apex. On
  repeated 429 responses it **lowers the rate** of later modules, then aborts
  cleanly if the blocking persists. Disable it with `--no-canary`.
- **Per-module 403/429 detection**: ffuf (M2, M6) detects as it streams, httpx
  (M5) detects on the aggregate. A trigger lowers the shared rate for downstream
  work. Tune it under `blocking_detection`.

> The tool does not send the requests itself (the binaries do), so it can only
> ask each tool to throttle and observe their output. A tool already in flight
> keeps its rate; the reduction applies to commands and modules started
> afterward.

## MCP server

`recon-mcp` (stdio transport, official `modelcontextprotocol/go-sdk`) is a thin
layer over the same code as the CLI:

- `recon_<module>`: runs a module and returns a **summary** (status, count,
  paths), never the raw output.
- `recon_scan`: full pipeline (or `modules`), blocking, writes the report.
- `recon_status`: state of each module, without running anything.
- `recon_report`: regenerates the aggregate files from `state.json`.

Each tool takes `config` and an optional `domain`, like the CLI.

## Script-based tools (`tool_paths`)

favUp, hosthunter and lazyegg are plain Python scripts with no stable PATH
binary. Reference their path in `tool_paths`; they are invoked as `python3 ...`.
A missing or empty key means the step is skipped with a warning rather than
treated as an error.

```yaml
tool_paths:
  favup: /path/to/fav-up/favUp.py
  hosthunter: /path/to/HostHunter/hosthunter.py
  lazyegg: /path/to/lazyegg/lazyegg.py
  webanalyze_apps: ~/.config/webanalyze/technologies.json
```

## License

MIT, see [LICENSE](LICENSE)

---

<sub>This repository was built with the help of AI.</sub>
