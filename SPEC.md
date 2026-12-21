# DepVet v1 Specification (Locked — Milestones 1–3)

## Purpose
DepVet evaluates candidate open-source package versions **before adoption** against a versioned company policy and emits an auditable, SHA-256-linked **Decision Record** (`schemaVersion`, `toolVersion`, `policyVersion`, `snapshotCollectedAt`, `snapshotSha256`, `coverage`, `findings`, `verdict`, and legal disclaimer).

## Locked Architectural Decisions
| Area | Decision |
| :--- | :--- |
| **Input model** | Package-first (`ECOSYSTEM:NAME@VERSION`, e.g., `maven:org.apache.logging.log4j:log4j-core@2.14.1` or `npm:@colors/colors@1.5.0`). |
| **Single data source (v1)** | Google `deps.dev` API v3 (`https://api.deps.dev/v3`), read-only over HTTPS. No API key required. |
| **Local TTL cache (M3)** | Optional disk cache (`~/.depvet/cache`, 6h default TTL) keyed by SHA-256 of canonical coordinate. Checks `snapshot.collectedAt` + `schemaVersion`; bypass with `--no-cache`. Cache I/O errors never fail a security run. |
| **Version matching** | Delegated to `deps.dev` by querying exact `(system, name, version)`. |
| **Transitive dependencies** | Evaluated for vulnerabilities and licenses when `deps.dev` provides a resolved graph. Repo/Scorecard health applies to the direct package only. Missing graphs emit explicit `UNKNOWN` findings. |
| **Findings vs. Coverage vs. Errors** | `coverage` tracks upstream availability separately from `findings`. `404` maps to `coverage = false` (`UNKNOWN`), never `PASS`. Missing license metadata is a factual finding (`FAIL` or `WARN`), never `UNKNOWN`. HTTP `429`, `5xx`, timeouts, and invalid JSON are `ERROR` (exit `2`). |
| **Advisory severity quirk** | `deps.dev` returns `cvss3Score: 0` when an advisory lacks CVSS v3 (e.g., CVSS v4-only). Normalized to `null` -> `ADVISORY_SEVERITY_UNKNOWN` (`UNKNOWN`). |
| **Expiring waivers (M2)** | Repo-committed `.vet/waivers.yaml` (or `--waivers`). Exact version pin + single `advisoryId` or `ruleId` + `owner` + `reason` + `expires`. Expired waivers emit `EXPIRED_WAIVER` (`FAIL`). |
| **Read-only manifest scanning (M2–M3)** | Parses `pom.xml` (XXE-hardened), `package.json`, `package-lock.json`, `requirements.txt`, and `go.mod` read-only. Never runs `mvn`, `npm`, `pip`, or `go`. Unpinned specs are reported as `skipped`. |
| **Output formats & hygiene** | `text`, `json`, `markdown`, and standalone `html` (with `--output FILE`). ANSI/control sequences stripped; Markdown and OWASP HTML characters escaped against spoofing and XSS. |

## Explicit Non-Goals (v1)
1. Static call-graph vulnerability reachability analysis.
2. Executing local package managers (`mvn`, `npm`, `pip`, `go`) or git hooks.
3. Custom cross-ecosystem advisory version-range comparators.
4. LLM summarization of READMEs or source files (excluded to prevent prompt injection and non-deterministic verdicts).
5. Legal compliance sign-off (license output is factual metadata only).
