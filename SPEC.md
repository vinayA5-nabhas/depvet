# DepVet v1 Specification (Locked — Milestones 1, 2 & 3)

## Purpose
DepVet (`0.3.0-M3`) evaluates candidate open-source package versions **before adoption** against a versioned company policy and emits an auditable, SHA-256-linked **Decision Record** (`schemaVersion`, `toolVersion`, `policyVersion`, `snapshotCollectedAt`, `snapshotSha256`, `coverage`, `findings`, `verdict`, and legal disclaimer).

## Locked Architectural Decisions

| Area | Decision |
| :--- | :--- |
| **Input model** | Package-first (`ECOSYSTEM:NAME@VERSION`, e.g., `maven:org.apache.logging.log4j:log4j-core@2.14.1` or `npm:@colors/colors@1.5.0`). Supported ecosystems: `maven`, `npm`, `pypi`, `go`, `cargo`, `nuget`, `rubygems`. |
| **Single data source (v1)** | Google `deps.dev` API v3 (`https://api.deps.dev/v3`), read-only over HTTPS. No API key required. |
| **Version matching** | Delegated to `deps.dev` by querying exact `(system, name, version)`; DepVet never parses ecosystem-specific advisory version ranges. |
| **Transitive dependencies** | Evaluated for vulnerabilities and licenses when `deps.dev` provides a resolved graph (capped at 150 unique nodes per target). Repo/Scorecard health applies to the direct package only. If `deps.dev` has no graph, `coverage.transitiveGraphAvailable` is `false` and an explicit `UNKNOWN` finding is emitted. |
| **Findings vs. Coverage vs. Errors** | `coverage` tracks upstream availability separately from `findings`. HTTP `404` on package, graph, or project lookups maps to `coverage = false` (`UNKNOWN`), never `PASS`. Missing license metadata is a factual finding (`FAIL` or `WARN`), never `UNKNOWN`. HTTP `429`, `5xx`, timeouts, and invalid JSON are `ERROR` (exit `2`). |
| **Advisory severity quirk** | `deps.dev` returns `cvss3Score: 0` when an advisory only has CVSS v4 or no CVSS v3 score. DepVet normalizes `<= 0` to `null` and emits `ADVISORY_SEVERITY_UNKNOWN` (`UNKNOWN`) instead of treating it as safe `0.0`. |
| **Fail-closed default** | `FAIL` exits `1`; `ERROR` exits `2`. Opt-in overrides: `--allow-errors` (CI resilience), `--strict` (promote `WARN` or skipped manifest entries to exit `1`), and policy `onUnknown: FAIL \| WARN` (default `WARN`). |
| **Reproducibility** | Decoupled into `check` (live fetch + evaluate) and `eval` (pure offline replay of a saved `EvidenceSnapshot`). Schema version mismatches fail with exit `2` rather than guessing. |
| **Expiring waivers (M2)** | Repo-committed `.vet/waivers.yaml` (or `--waivers`). Every waiver pins exact `ECOSYSTEM:NAME@VERSION`, binds to exactly one `advisoryId` or `ruleId`, and requires `id`, `owner`, `reason`, and `expires` (`YYYY-MM-DD`). Active waivers convert matched findings to `WAIVED`; expired waivers targeting the package or its transitives emit `EXPIRED_WAIVER` (`FAIL`). |
| **Batch & compare partial failures (M2)** | `compare` and `scan` evaluate all targets, record per-target `ERROR` entries, and exit `2` if any target errored (unless `--allow-errors` is set). |
| **Read-only manifest scanning (M2 & M3)** | `scan` parses `pom.xml` (XXE-hardened XML + `${property}` resolution), `package.json`, `package-lock.json`, `requirements.txt` (`==` pins), and `go.mod` (`require` blocks, optional `// indirect` with `--include-dev`) strictly read-only. Never executes `mvn`, `npm`, `pip`, or `go`. Unpinned ranges or BOM-managed versions are reported transparently as `SKIPPED`. |
| **Local TTL cache (M3)** | `SnapshotCache` stores fetched `EvidenceSnapshot` JSON under `~/.depvet/cache` with a 6-hour default TTL (configurable via `--cache-dir`, `--cache-ttl-hours`, or disabled via `--no-cache`). Cached snapshots preserve their original `collectedAt` timestamp. |
| **Output formats (M1–M3)** | `text` (sanitized console summary), `json` (machine-readable `DecisionRecord` or `BatchReport`), `markdown` (escaped PR/RFC tables), and `html` (standalone, zero-dependency, XSS-escaped report via `--output FILE`). |
| **Security hygiene** | Never invokes package managers, build scripts, or git hooks. Strips ANSI escape sequences and control characters before terminal output, escapes Markdown special characters for PR comments, and applies OWASP HTML escaping for standalone HTML reports. |

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All evaluated targets `PASS` (or `WARN` without `--strict`; or `ERROR` when `--allow-errors` is explicitly set). |
| `1` | One or more targets `FAIL` (including expired waivers), or `WARN` / skipped manifest entries when `--strict` is set. |
| `2` | Upstream/runtime `ERROR` (including partial batch errors), invalid CLI arguments, malformed YAML/manifest, or snapshot schema mismatch. |

## Explicit Non-Goals (v1)
1. Static call-graph vulnerability reachability analysis.
2. Executing local package managers (`mvn`, `npm`, `pip`, `go`) or git hooks.
3. Custom cross-ecosystem advisory version-range comparators.
4. LLM summarization of READMEs or source files (excluded to prevent prompt injection and non-deterministic verdicts).
5. Legal compliance sign-off (license output is factual metadata only).

## Milestone Status
- **Milestone 1 (Done):** Single-target `check`, offline `eval`, `deps.dev` v3 client, YAML policy config, canonical snapshot SHA-256 hashing, ANSI sanitization, deterministic exit codes, full JavaDocs, and offline + local-HTTP fixture tests.
- **Milestone 2 (Done):** Exact-version expiring waivers (`.vet/waivers.yaml`), `compare` mode, read-only `pom.xml`/`package.json`/`package-lock.json` `scan` mode, and escaped `--format markdown` export.
- **Milestone 3 (Done):** Local TTL `SnapshotCache`, standalone XSS-escaped `--format html` reports (`--output`), read-only `requirements.txt` and `go.mod` manifest parsers, and GitHub Actions CI (`.github/workflows/ci.yml`).
- **Milestone 4 (Planned):** `--format sarif` for GitHub Security tab integration, SLSA provenance attestation checks, and `GetVersionBatch` optimization.