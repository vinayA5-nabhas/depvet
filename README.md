# DepVet CLI (`0.3.0-M3`)

[![DepVet CI](https://github.com/vinayA5-nabhas/depvet/actions/workflows/ci.yml/badge.svg)](https://github.com/vinayA5-nabhas/depvet/actions/workflows/ci.yml)
![CLI](https://img.shields.io/badge/interface-CLI-111111)
![Java 21](https://img.shields.io/badge/Java-21-ED8B00)
![Maven](https://img.shields.io/badge/Maven-3.x-C71A36)

DepVet is a lightweight **Java 21** command-line tool that vets candidate open-source package versions **before adoption**. Given an exact package version (`ECOSYSTEM:NAME@VERSION`) or a supported manifest file, it fetches evidence from Google's public `deps.dev` v3 API, evaluates a versioned policy (plus optional repo-committed waivers), and produces an explainable **Decision Record** stamped with a deterministic SHA-256 hash of the underlying evidence snapshot.

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Setup, Test, JavaDocs & Build](#2-setup-test-javadocs--build)
3. [Target Coordinates & Supported Manifests](#3-target-coordinates--supported-manifests)
4. [All Commands & Options](#4-all-commands--options)
5. [Common Workflows & Copy-Paste Examples](#5-common-workflows--copy-paste-examples)
6. [Viewing Output with Different Commands](#6-viewing-output-with-different-commands)
7. [Sample Outputs](#7-sample-outputs)
8. [Verdicts, Findings & Coverage Model](#8-verdicts-findings--coverage-model)
9. [Exit Codes](#9-exit-codes)
10. [Configuration: Policy & Waivers YAML](#10-configuration-policy--waivers-yaml)
11. [Local Snapshot Cache](#11-local-snapshot-cache)
12. [GitHub Actions CI](#12-github-actions-ci)
13. [Project Structure](#13-project-structure)
14. [Security Hygiene & Non-Goals](#14-security-hygiene--non-goals)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. Prerequisites

* **Java 21 LTS** or newer (JDK, not just JRE, so Maven can compile and generate JavaDocs).
* **Apache Maven 3.x** (any current release supporting Java 21).
* Internet access to `https://api.deps.dev/v3` for live checks (`eval` and `mvn test` run fully offline). No API key is required.

Verify both tools before building:

**Windows PowerShell:**
```powershell
java -version
mvn -version
```

**Git Bash / Linux / macOS:**
```bash
java -version
mvn -version
```

---

## 2. Setup, Test, JavaDocs & Build

### Step 1: Extract and enter the project folder

**Windows PowerShell:**
```powershell
Expand-Archive -Path depvet.zip -DestinationPath . -Force
cd depvet
```

**Git Bash / Linux / macOS:**
```bash
unzip -o depvet.zip
cd depvet
```

### Step 2: Run unit and local HTTP-fixture tests

All tests run locally with zero internet access (upstream calls are exercised against an embedded JDK `HttpServer`).

```powershell
mvn test
```

Expected result: Maven ends with `BUILD SUCCESS` and zero test failures.

### Step 3: Generate HTML JavaDoc documentation

Every package, class, record, enum, and public method includes JavaDocs, and the source files include inline comments explaining each step.

```powershell
mvn javadoc:javadoc
```

Open the generated site:

**Windows PowerShell:**
```powershell
Start-Process .\target\reports\apidocs\index.html
# On older Maven versions, use:
# Start-Process .\target\site\apidocs\index.html
```

**macOS:**
```bash
open target/reports/apidocs/index.html
```

**Linux:**
```bash
xdg-open target/reports/apidocs/index.html
```

### Step 4: Build the runnable fat JAR

```powershell
mvn package
```

This creates a single self-contained JAR at `target/depvet.jar`. *(To skip re-running tests during packaging, run `mvn package -DskipTests`.)*

### Step 5: Verify the CLI starts and inspect help

```powershell
java -jar target\depvet.jar --version
java -jar target\depvet.jar --help
java -jar target\depvet.jar check --help
java -jar target\depvet.jar eval --help
java -jar target\depvet.jar compare --help
java -jar target\depvet.jar scan --help
```

*(On Linux/macOS/Git Bash, use forward slashes: `target/depvet.jar`.)*

---

## 3. Target Coordinates & Supported Manifests

### Package Coordinate Format (`ECOSYSTEM:NAME@VERSION`)

DepVet requires an **exact version** (no floating ranges or `latest` tags) so vulnerability range matching stays delegated to `deps.dev`.

| Ecosystem | Example Coordinate | Notes |
| :--- | :--- | :--- |
| `maven` | `maven:org.apache.logging.log4j:log4j-core@2.14.1` | Splits on the first `:`, keeping `groupId:artifactId` intact |
| `npm` | `npm:lodash@4.17.21` | Standard npm package |
| `npm` (scoped) | `npm:@colors/colors@1.5.0` | Splits on the last `@`, keeping `@scope/` intact |
| `pypi` | `pypi:requests@2.32.3` | Exact Python package version |
| `go` | `go:github.com/gin-gonic/gin@v1.10.0` | Go module path + version tag |
| `cargo` | `cargo:serde@1.0.215` | Supported by `deps.dev` coordinate allowlist |
| `nuget` | `nuget:Newtonsoft.Json@13.0.3` | Supported by `deps.dev` coordinate allowlist |
| `rubygems` | `rubygems:rails@7.2.0` | Supported by `deps.dev` coordinate allowlist |

### Supported Manifest Files (`scan`)

`scan` reads files directly without executing `mvn`, `npm`, `pip`, or `go`. Detection keys on **exact manifest filenames** (not bare extensions like `*.txt` or `*.xml`), so unrelated files such as `notes.txt`, `config.json`, or `settings.xml` are rejected with `ERROR [INVALID_MANIFEST]` (exit code `2`).

| Recognized Filename | Parsed Entries | Skipped Transparently (`SKIPPED`) | `--include-dev` Effect |
| :--- | :--- | :--- | :--- |
| `pom.xml` | Direct `<dependencies>` with literal versions or `${property}` values defined in `<properties>` (XXE-hardened XML parser) | Missing `<version>` (BOM/parent-managed), unresolved `${...}` placeholders, Maven ranges (`[1.0,2.0)`) | Includes `<scope>test</scope>` dependencies |
| `package.json` | Exact semver pins (e.g., `4.17.21`) | Ranges (`^`, `~`, `>=`, `*`, `x`, `\|\|`), URLs, workspace refs | Includes `devDependencies` |
| `package-lock.json`, `npm-shrinkwrap.json` (v2/v3) | Top-level `packages["node_modules/..."]` entries | Entries missing an exact `version` field | Includes entries marked `"dev": true` |
| `requirements.txt`, `requirements-*.txt`, `requirements_*.txt`, `*-requirements.txt`, `*_requirements.txt` | Exact `==` / `===` pins (extras and `;` markers stripped) | Ranges (`>=`, `~=`), pip flags (`-r`, `-e`, `--index-url`), VCS/URL specs | No change (all parsed lines use the same rule) |
| `go.mod` | Single-line and `require ( ... )` module entries | Unrecognized or unpinned `require` entries | Includes `// indirect` entries |

#### Unsupported Lockfiles (`SKIPPED`)

Recognized lockfiles that are not yet parsed in v1—`yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, `Gemfile.lock`, `go.sum`, `uv.lock`, `composer.lock`, and `packages.lock.json`—are reported transparently as a `SKIPPED` entry instead of crashing with an invalid-manifest error:

* Default `scan yarn.lock`: prints `SKIPPED=1` explaining the unsupported lockfile format and exits `0`.
* Strict `scan yarn.lock --strict`: exits `1` because `SKIPPED > 0`.

---

## 4. All Commands & Options

### Global Options

| Option | Description |
| :--- | :--- |
| `-h`, `--help` | Print usage help for the root CLI or subcommand |
| `-V`, `--version` | Print version (`depvet 0.3.0-M3`) |

### `check` — Live single-package vetting

```text
java -jar target/depvet.jar check ECOSYSTEM:NAME@VERSION [options]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `-p`, `--policy PATH` | built-in defaults | Path to a custom YAML policy file |
| `-w`, `--waivers PATH` | `.vet/waivers.yaml` if present | Path to a YAML waivers file |
| `-f`, `--format FORMAT` | `text` | Output format: `text`, `json`, `markdown`, or `html` |
| `-o`, `--output PATH` | stdout | Write rendered report to file (nothing printed to stdout) |
| `--save-snapshot PATH` | — | Save raw `EvidenceSnapshot` JSON for offline replay |
| `--save-record PATH` | — | Save `DecisionRecord` JSON alongside any rendered format |
| `--strict` | off | Promote `WARN` verdicts to exit code `1` |
| `--allow-errors` | off | Fail-open override: exit `0` on upstream API errors (error still printed to stderr) |
| `--no-cache` | off | Bypass local TTL cache and force a fresh `deps.dev` fetch |
| `--cache-dir PATH` | `~/.depvet/cache` | Override local snapshot cache directory |
| `--cache-ttl-hours N` | `6` | Cache freshness TTL in hours (`<= 0` disables caching) |

### `eval` — Offline snapshot replay

```text
java -jar target/depvet.jar eval SNAPSHOT_JSON [options]
```

Runs with zero network calls against a previously saved `EvidenceSnapshot`. If the snapshot's `schemaVersion` does not match the policy's `requiredSnapshotSchema`, DepVet exits with code `2` (`SCHEMA_MISMATCH`) instead of guessing.

| Option | Default | Description |
| :--- | :--- | :--- |
| `-p`, `--policy PATH` | built-in defaults | Path to a custom YAML policy file |
| `-w`, `--waivers PATH` | `.vet/waivers.yaml` if present | Path to a YAML waivers file |
| `-f`, `--format FORMAT` | `text` | Output format: `text`, `json`, `markdown`, or `html` |
| `-o`, `--output PATH` | stdout | Write rendered report to file |
| `--save-record PATH` | — | Save `DecisionRecord` JSON to file |
| `--strict` | off | Promote `WARN` verdicts to exit code `1` |

### `compare` — Side-by-side comparison (2+ packages)

```text
java -jar target/depvet.jar compare PKG_A PKG_B [PKG_C ...] [options]
```

Evaluates every candidate package and keeps going if one candidate fails or returns an upstream error (partial-failure continuation).

| Option | Default | Description |
| :--- | :--- | :--- |
| `-p`, `--policy PATH` | built-in defaults | Path to a custom YAML policy file |
| `-w`, `--waivers PATH` | `.vet/waivers.yaml` if present | Path to a YAML waivers file |
| `-f`, `--format FORMAT` | `text` | Output format: `text`, `json`, `markdown`, or `html` |
| `-o`, `--output PATH` | stdout | Write rendered report to file |
| `--save-report PATH` | — | Save full `BatchReport` JSON to file |
| `--strict` | off | Promote `WARN` verdicts to exit code `1` |
| `--allow-errors` | off | Do not exit `2` when one or more targets hit upstream/input errors |
| `--no-cache` | off | Bypass local TTL cache |
| `--cache-dir PATH` | `~/.depvet/cache` | Override local snapshot cache directory |
| `--cache-ttl-hours N` | `6` | Cache freshness TTL in hours |

### `scan` — Read-only manifest batch scan

```text
java -jar target/depvet.jar scan MANIFEST_FILE [options]
```

Accepts all `compare` options plus:

| Option | Default | Description |
| :--- | :--- | :--- |
| `--include-dev` | off | Include Maven `test`-scoped deps, npm `devDependencies`, and Go `// indirect` modules |

*(Under `scan --strict`, both `WARN` verdicts and any `SKIPPED` unpinned manifest entries promote the exit code to `1`.)*

---

## 5. Common Workflows & Copy-Paste Examples

Use `target\depvet.jar` in Windows PowerShell and `target/depvet.jar` in Git Bash / Linux / macOS.

### Single package check (text)
```powershell
java -jar target\depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1
java -jar target\depvet.jar check npm:@colors/colors@1.5.0
java -jar target\depvet.jar check pypi:requests@2.32.3
java -jar target\depvet.jar check go:github.com/gin-gonic/gin@v1.10.0
```

### Save a snapshot and replay offline with a custom policy
```powershell
# Step 1: Fetch once and save both the raw snapshot and decision JSON
java -jar target\depvet.jar check npm:lodash@4.17.21 `
  --save-snapshot lodash-snapshot.json `
  --save-record lodash-decision.json

# Step 2: Re-evaluate offline with a custom policy and waivers (zero network calls)
java -jar target\depvet.jar eval lodash-snapshot.json `
  --policy sample-policy.yaml `
  --waivers .vet\waivers.yaml
```

*(In Bash/Linux/macOS, replace PowerShell backticks `` ` `` with backslashes `\`.)*

### Compare competing libraries side-by-side
```powershell
java -jar target\depvet.jar compare npm:lodash@4.17.21 npm:ramda@0.30.1
java -jar target\depvet.jar compare npm:lodash@4.17.21 npm:ramda@0.30.1 npm:underscore@1.13.7 --format markdown
```

### Read-only manifest scans
```powershell
# Scan this project's own pom.xml
java -jar target\depvet.jar scan pom.xml

# Include test/dev/indirect dependencies
java -jar target\depvet.jar scan pom.xml --include-dev
java -jar target\depvet.jar scan package.json --include-dev
java -jar target\depvet.jar scan package-lock.json
java -jar target\depvet.jar scan requirements.txt
java -jar target\depvet.jar scan go.mod --include-dev
```

### Custom policy, strict CI gate & cache bypass
```powershell
# Custom policy + force fresh upstream fetch + fail on WARN
java -jar target\depvet.jar check npm:lodash@4.17.21 `
  --policy sample-policy.yaml `
  --no-cache `
  --strict

# Save HTML report AND machine-readable JSON audit report in one command
java -jar target\depvet.jar scan pom.xml `
  --format html `
  --output scan-report.html `
  --save-report scan-report.json

# Use a project-local cache with a 24-hour TTL
java -jar target\depvet.jar scan package-lock.json `
  --cache-dir .depvet-cache `
  --cache-ttl-hours 24

# Resilience mode in CI (still prints errors to stderr, but exits 0 instead of 2 on API outage)
java -jar target\depvet.jar scan pom.xml --allow-errors
```

---

## 6. Viewing Output with Different Commands

### Important note on `--output`
When you pass `--output FILE`, DepVet writes the report silently to that file and prints **nothing** to the terminal. That is expected—use the commands below to confirm the file was created and inspect it.

### A. Text output (terminal & saved `.txt` file)

**Windows PowerShell:**
```powershell
# Print directly to terminal
java -jar target\depvet.jar check npm:lodash@4.17.21

# Page through long output one screen at a time
java -jar target\depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1 | Out-Host -Paging

# Save to file and read it back
java -jar target\depvet.jar compare npm:lodash@4.17.21 npm:ramda@0.30.1 --output compare.txt
Test-Path .\compare.txt
Get-Content .\compare.txt
```

**Git Bash / Linux / macOS:**
```bash
java -jar target/depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1 | less
java -jar target/depvet.jar compare npm:lodash@4.17.21 npm:ramda@0.30.1 --output compare.txt
cat compare.txt
```

### B. Markdown output (PR comments, RFCs & VS Code preview)

```powershell
# Print Markdown directly to stdout
java -jar target\depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1 --format markdown

# Save Markdown and view raw content
java -jar target\depvet.jar compare npm:lodash@4.17.21 npm:ramda@0.30.1 --format markdown --output compare.md
Get-Content .\compare.md

# Open in VS Code (press Ctrl+Shift+V inside VS Code for rendered table preview)
code .\compare.md
```

**Copy straight to clipboard for pasting into a GitHub PR comment (PowerShell):**
```powershell
java -jar target\depvet.jar compare npm:lodash@4.17.21 npm:ramda@0.30.1 --format markdown | Set-Clipboard
```

*(On macOS use `| pbcopy`; on Linux with `xclip` use `| xclip -selection clipboard`.)*

### C. HTML output (browser view)

```powershell
# Generate standalone offline HTML report
java -jar target\depvet.jar compare npm:lodash@4.17.21 npm:ramda@0.30.1 --format html --output compare.html

# Confirm file exists, then open in default browser
Test-Path .\compare.html
Start-Process .\compare.html
```

**macOS / Linux:**
```bash
java -jar target/depvet.jar compare npm:lodash@4.17.21 npm:ramda@0.30.1 --format html --output compare.html
ls -lh compare.html
open compare.html      # macOS
xdg-open compare.html  # Linux
```

*(Do not paste two commands on one line without `;` or a newline—for example `Start-Process .\compare.html`, never `Start-Process compare.htmlStart-Process compare.html`.)*

### D. JSON output (inspection & automation)

**Save and read JSON in Windows PowerShell (`ConvertFrom-Json`):**
```powershell
# Single target
java -jar target\depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1 --format json --output decision.json
$d = Get-Content .\decision.json -Raw | ConvertFrom-Json
$d.verdict
$d.snapshotSha256
$d.findings | Select-Object status, scope, ruleId, subject | Format-Table -AutoSize

# Filter only FAIL findings
$d.findings | Where-Object { $_.status -eq "FAIL" } | Format-List

# Batch report (compare / scan)
java -jar target\depvet.jar scan pom.xml --format json --output scan.json
$r = Get-Content .\scan.json -Raw | ConvertFrom-Json
$r.summary
$r.items | Select-Object target, @{N='verdict';E={$_.decision.verdict}}, error | Format-Table -AutoSize
$r.skipped | Format-Table -AutoSize
```

**Inspect JSON in Git Bash / Linux / macOS (`jq`):**
```bash
# Single target
java -jar target/depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1 --format json > decision.json
jq '{verdict, policyVersion, snapshotSha256}' decision.json
jq -r '.findings[] | select(.status=="FAIL") | "\(.ruleId): \(.message)"' decision.json

# Batch report
java -jar target/depvet.jar scan pom.xml --format json > scan.json
jq '.summary' scan.json
jq -r '.items[] | "\(.target): \(.decision.verdict // "ERROR")"' scan.json
jq -r '.skipped[] | "\(.coordinate) -> \(.reason)"' scan.json
```

### E. Checking the exit code after any run

Run immediately after the `java -jar ...` command (before running any other command that resets the status):

**Windows PowerShell:**
```powershell
java -jar target\depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1
$LASTEXITCODE
# Expected: 1 (FAIL)
```

**Git Bash / Linux / macOS:**
```bash
java -jar target/depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1
echo $?
# Expected: 1 (FAIL)
```

**Windows Command Prompt (`cmd.exe`):**
```cmd
java -jar target\depvet.jar check maven:org.apache.logging.log4j:log4j-core@2.14.1
echo %ERRORLEVEL%
```

### F. Capturing stderr separately from stdout (for API errors & cache warnings)

```powershell
# PowerShell: save JSON stdout to out.json and errors/warnings to err.txt
java -jar target\depvet.jar check npm:lodash@4.17.21 --format json > out.json 2> err.txt
Get-Content .\err.txt
```

```bash
# Bash / Linux / macOS
java -jar target/depvet.jar check npm:lodash@4.17.21 --format json > out.json 2> err.txt
cat err.txt
```

---

## 7. Sample Outputs

> *Note:* The live examples below were captured on **December 21, 2026** (using `depvet 0.3.0-M3`). On `0.3.0-M3`, `Tool Version` / `Tool / Schema` reports `0.3.0-M3`, and advisory counts, scores, and timestamps can change over time as `deps.dev` updates.

### Sample `compare` (`text`)
```text
================================================================================
DepVet Side-by-Side Candidate Comparison
================================================================================
Policy       : default-1.0
Tool Version : 0.3.0-M3
Evaluated At : 2026-12-21T05:44:59.964166200Z
Summary      : total=2 | PASS=1 | WARN=0 | FAIL=1 | ERROR=0 | SKIPPED=0

--- Target Comparison ---
  TARGET                                         VERDICT FAILS  WARNS  WAIVED  UNKNOWNS
  --------------------------------------------------------------------------------------
  npm:lodash@4.17.21                             FAIL    1      1      0       0
  npm:ramda@0.30.1                               PASS    0      0      0       0

--- Notable Findings (FAIL / WARN / UNKNOWN / WAIVED) ---
  [FAIL   ] DIRECT     DIRECT_VULNERABILITY          npm:lodash@4.17.21 -> GHSA-r5fr-rjxr-66jc (CVE-2026-4800) [CVSS 8.1 >= 7.0]: lodash vulnerable to Code Injection via `_.template` imports key names
  [WARN   ] DIRECT     DIRECT_VULNERABILITY          npm:lodash@4.17.21 -> GHSA-xxjr-mmjv-4gpg (CVE-2025-13465) [CVSS 6.5 >= 4.0]: Lodash has Prototype Pollution Vulnerability in `_.unset`, `_.omit`, and `_.pullAt` functions

Disclaimer: License metadata is sourced from deps.dev as factual input only and is not legal advice. Confirm license obligations with legal or compliance before adoption.
```

### Sample `scan pom.xml` (`text`)
```text
================================================================================
DepVet Read-Only Manifest Scan
================================================================================
Manifest     : pom.xml
Policy       : default-1.0
Tool Version : 0.3.0-M3
Evaluated At : 2026-12-21T05:45:16.227304200Z
Summary      : total=1 | PASS=1 | WARN=0 | FAIL=0 | ERROR=0 | SKIPPED=3

--- Target Comparison ---
  TARGET                                         VERDICT FAILS  WARNS  WAIVED  UNKNOWNS
  --------------------------------------------------------------------------------------
  maven:info.picocli:picocli@4.7.7               PASS    0      0      0       0

--- Notable Findings (FAIL / WARN / UNKNOWN / WAIVED) ---
  None — all evaluated targets passed cleanly.

--- Skipped Manifest Entries (3) ---
  [SKIPPED] maven:com.fasterxml.jackson.core:jackson-databind — No explicit <version> (likely managed by parent POM or BOM); read-only scan does not run mvn
  [SKIPPED] maven:com.fasterxml.jackson.dataformat:jackson-dataformat-yaml — No explicit <version> (likely managed by parent POM or BOM); read-only scan does not run mvn
  [SKIPPED] maven:com.fasterxml.jackson.datatype:jackson-datatype-jsr310 — No explicit <version> (likely managed by parent POM or BOM); read-only scan does not run mvn

Disclaimer: License metadata is sourced from deps.dev as factual input only and is not legal advice. Confirm license obligations with legal or compliance before adoption.
```

### Sample `DecisionRecord` (`json` schema)
```json
{
  "schemaVersion": "1.0",
  "toolVersion": "0.3.0-M3",
  "policyVersion": "default-1.0",
  "evaluatedAt": "2026-12-21T05:44:49.340506900Z",
  "snapshotCollectedAt": "2026-12-21T05:44:47.520683800Z",
  "snapshotSha256": "<64-char-lowercase-sha256-hex>",
  "target": {
    "system": "maven",
    "name": "org.apache.logging.log4j:log4j-core",
    "version": "2.14.1"
  },
  "verdict": "FAIL",
  "coverage": {
    "packageIndexed": true,
    "transitiveGraphAvailable": true,
    "repoLinked": false,
    "scorecardAvailable": false,
    "transitiveGraphNote": null
  },
  "findings": [
    {
      "ruleId": "DIRECT_VULNERABILITY",
      "status": "FAIL",
      "scope": "DIRECT",
      "subject": "maven:org.apache.logging.log4j:log4j-core@2.14.1",
      "message": "GHSA-jfh8-c2jp-5v3q (CVE-2021-44228) [CVSS 10.0 >= 7.0]: Remote code injection in Log4j"
    }
  ],
  "legalDisclaimer": "License metadata is sourced from deps.dev as factual input only and is not legal advice. Confirm license obligations with legal or compliance before adoption."
}
```

---

## 8. Verdicts, Findings & Coverage Model

### Overall Verdict Precedence
1. Any `FAIL` finding (including `EXPIRED_WAIVER`) → **`FAIL`**
2. Any `UNKNOWN` finding when policy sets `onUnknown: FAIL` → **`FAIL`**
3. Any `WARN` or `UNKNOWN` finding → **`WARN`**
4. Otherwise → **`PASS`** (`WAIVED` findings remain visible for audit trails without blocking)

### Individual Finding Statuses
| Status | Meaning |
| :--- | :--- |
| `PASS` | Rule satisfied policy requirements |
| `WARN` | Non-blocking risk or coverage warning |
| `FAIL` | Policy blocker violated or an applicable waiver expired |
| `UNKNOWN` | Required upstream data unavailable (not treated as `PASS`) |
| `WAIVED` | Matched an active, exact-version waiver (audit trail preserved in message) |

### Key Coverage & Data Handling Rules
* **Upstream `404` vs. runtime errors:** HTTP `404` on package, dependency graph, or project/Scorecard lookups sets the matching `coverage` flag to `false` (`UNKNOWN`). HTTP `429`, `5xx`, timeouts, or malformed JSON raise an `ERROR` (exit `2`).
* **Missing license metadata:** Reported as a factual finding (`MISSING_LICENSE`: `FAIL` or `WARN` per policy), not `UNKNOWN`.
* **Transitive checks:** Vulnerabilities and licenses run on both direct and resolved transitive packages (capped at `150` unique transitive lookups per target; exceeding the cap sets `transitiveGraphAvailable = false`). OpenSSF Scorecard checks apply to the direct package's linked repository only.
* **CVSS v3 quirk in `deps.dev`:** When an advisory has no CVSS v3 score (such as CVSS v4-only advisories), `deps.dev` returns `cvss3Score: 0`. DepVet normalizes `<= 0` to `null` and emits `ADVISORY_SEVERITY_UNKNOWN` (`UNKNOWN`) instead of treating it as a safe `0.0`.
* **SPDX expressions:** Handles single IDs, `OR` dual licenses (passes if any branch is allowed; fails only if all are denied), `AND` compound licenses (fails if any term is denied; passes only if all are allowed), and `deps.dev`'s `non-standard` label (`WARN`).

---

## 9. Exit Codes

| Code | Single (`check` / `eval`) | Batch (`compare` / `scan`) |
| :--- | :--- | :--- |
| `0` | `PASS`, or `WARN` without `--strict`, or upstream `ERROR` with `--allow-errors` | Zero errors (or `--allow-errors`), zero `FAIL`, and (if `--strict`) zero `WARN` and zero `SKIPPED` |
| `1` | `FAIL` (including expired waivers), or `WARN` with `--strict` | One or more `FAIL`, or (`--strict` with any `WARN` or `SKIPPED`) |
| `2` | Upstream/API `ERROR`, invalid target/flags/YAML, missing snapshot, or `SCHEMA_MISMATCH` | One or more per-target `ERROR` entries (unless `--allow-errors`), invalid manifest/config, or I/O error |

---

## 10. Configuration: Policy & Waivers YAML

### Policy File (`--policy`, see `sample-policy.yaml`)

Omitted keys fall back to the built-in defaults. Unknown YAML keys are rejected (`ignoreUnknown = false`) so typos cannot silently weaken checks.

| Key | Built-in Default | `sample-policy.yaml` | Notes |
| :--- | :--- | :--- | :--- |
| `policyVersion` | `"default-1.0"` | `"acme-corp-1.0"` | Stamped into every `DecisionRecord` and `BatchReport` |
| `requiredSnapshotSchema` | `"1.0"` | `"1.0"` | Must match `snapshot.schemaVersion` |
| `failOnCvssAtLeast` | `7.0` | `7.0` | CVSS v3 score threshold for `FAIL` |
| `warnOnCvssAtLeast` | `4.0` | `4.0` | CVSS v3 score threshold for `WARN` (must be `<= failOnCvssAtLeast`) |
| `failOnDeprecated` | `true` | `true` | `FAIL` if `true`, else `WARN` when version is deprecated |
| `warnBelowScorecard` | `5.0` | `5.5` | Emit `LOW_SCORECARD_SCORE` (`WARN`) below this 0–10 score |
| `allowedLicenses` | `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense` | same | Allowed SPDX IDs |
| `deniedLicenses` | `AGPL-3.0-only`, `AGPL-3.0-or-later`, `GPL-3.0-only`, `GPL-3.0-or-later`, `GPL-2.0-only`, `GPL-2.0-or-later`, `SSPL-1.0` | same | Denied SPDX IDs (`FAIL`) |
| `onMissingLicense` | `FAIL` | `FAIL` | `FAIL` or `WARN` |
| `onUnknown` | `WARN` | `WARN` | `WARN` or `FAIL` |

### Waivers File (`--waivers`, auto-loads `.vet/waivers.yaml` if present)

Commit `.vet/waivers.yaml` to Git so pull-request reviews and commit history provide the approval trail. Validation rules enforced at load time:

* Every entry requires `id`, `target`, `owner`, `reason`, and an ISO `expires` date (`YYYY-MM-DD`).
* `target` must pin an exact `ECOSYSTEM:NAME@VERSION` — a waiver for `lib@1.2.0` does not apply to `lib@1.3.0`.
* Specify **exactly one** of `advisoryId` (matches primary GHSA/OSV ID or CVE alias) or `ruleId` (e.g., `LOW_SCORECARD_SCORE`).
* Unknown YAML keys are rejected.
* A waiver stays active **through** its `expires` date (UTC). Starting the next day, any evaluation touching that exact package (direct or transitive) emits `EXPIRED_WAIVER` (`FAIL`) without suppressing the underlying finding.

```yaml
waiverSchemaVersion: "1.0"
waivers:
  - id: "W-2026-001"
    target: "maven:org.apache.logging.log4j:log4j-core@2.14.1"
    advisoryId: "CVE-2021-44228"
    owner: "platform-sec@example.com"
    reason: "Offline batch tool with no untrusted network input; upgrade tracked in SEC-412."
    expires: "2027-03-31"
```

---

## 11. Local Snapshot Cache

* **Default location:** `~/.depvet/cache` (on Windows typically `C:\Users\<username>\.depvet\cache`).
* **File naming:** `<sha256-of-canonical-coordinate>.json` (OS-safe across Windows, macOS, and Linux).
* **Default TTL:** `6` hours, checked against `snapshot.collectedAt` in UTC and matching `schemaVersion`.
* **Resilience:** Corrupted files or older schemas act as cache misses and trigger a fresh fetch. Cache write errors print a warning to stderr without failing the security check.

**Inspect or clear the cache:**
```powershell
# List cached snapshots (PowerShell)
Get-ChildItem "$env:USERPROFILE\.depvet\cache"

# Clear cache completely (PowerShell)
Remove-Item "$env:USERPROFILE\.depvet\cache\*.json" -Force
```

```bash
# Bash / Linux / macOS
ls -lh ~/.depvet/cache
rm -f ~/.depvet/cache/*.json
```

---

## 12. GitHub Actions CI

`.github/workflows/ci.yml` runs on pushes and pull requests targeting `main` or `master` using Java 21 (Temurin):

1. `mvn -B test` — runs unit and local HTTP-fixture tests.
2. `mvn -B javadoc:javadoc` — confirms JavaDocs compile cleanly (`failOnError = true`).
3. `mvn -B package -DskipTests` — builds `target/depvet.jar`.
4. `java -jar target/depvet.jar scan pom.xml --format markdown --no-cache` — dogfoods a read-only self-scan on `pom.xml`.

---

## 13. Project Structure

```text
depvet/
├── .github/workflows/ci.yml        # Automated CI pipeline
├── .gitignore
├── .vet/waivers.yaml               # Repo-committed exact-version expiring waivers
├── pom.xml                         # Maven build (Java 21, Picocli 4.7.7, Jackson 2.21.10 LTS, JUnit 5.14.5)
├── sample-policy.yaml              # Commented example policy override
├── README.md                       # This guide
├── SPEC.md                         # Locked v1–M3 architectural specification
└── src/
    ├── main/java/com/depvet/
    │   ├── DepVetCli.java          # Picocli entry point & subcommands (check, eval, compare, scan)
    │   ├── cache/
    │   │   └── SnapshotCache.java  # SHA-256-keyed local disk TTL cache
    │   ├── client/
    │   │   ├── DepsDevClient.java  # Read-only deps.dev v3 HTTP client
    │   │   └── UpstreamApiException.java
    │   ├── engine/
    │   │   ├── PolicyEvaluator.java
    │   │   ├── SchemaMismatchException.java
    │   │   └── SnapshotHasher.java
    │   ├── manifest/
    │   │   ├── ManifestParser.java # Read-only pom.xml, package.json, lockfile, requirements.txt, go.mod
    │   │   └── ManifestParseResult.java
    │   ├── model/
    │   │   ├── BatchReport.java
    │   │   ├── DecisionRecord.java
    │   │   ├── EvidenceSnapshot.java
    │   │   ├── PackageRef.java
    │   │   ├── PolicyConfig.java
    │   │   └── WaiverConfig.java
    │   └── output/
    │       ├── HtmlRenderer.java   # Standalone XSS-safe HTML5 report renderer
    │       ├── JsonSupport.java
    │       ├── MarkdownRenderer.java
    │       ├── TerminalRenderer.java
    │       └── TerminalSanitizer.java
    └── test/java/com/depvet/
        ├── DepVetCliTest.java
        ├── DepsDevClientTest.java
        ├── HtmlRendererTest.java
        ├── JsonSupportTest.java
        ├── ManifestParserTest.java
        ├── MarkdownRendererTest.java
        ├── PolicyEvaluatorTest.java
        ├── SnapshotCacheTest.java
        ├── SnapshotHasherTest.java
        ├── TerminalRendererTest.java
        └── TerminalSanitizerTest.java
```

---

## 14. Security Hygiene & Non-Goals

### Security Hygiene Built In
* Does not execute `mvn`, `npm`, `pip`, `go`, build scripts, or git hooks.
* XML parsing for `pom.xml` disables `DOCTYPE` declarations and external entities to block XXE attacks.
* Strips ANSI escape sequences and ISO control characters before terminal output.
* Escapes Markdown table/link characters in Markdown output and all five OWASP HTML characters in HTML output to mitigate spoofing and XSS.
* Rejects unknown keys in policy and waiver YAML files.

### Explicit Non-Goals (v1)
1. Static call-graph vulnerability reachability analysis.
2. Executing local package managers (`mvn`, `npm`, `pip`, `go`) or git hooks.
3. Custom cross-ecosystem advisory version-range comparators.
4. LLM summarization of READMEs or source code (excluded to avoid prompt injection and non-deterministic verdicts).
5. Legal compliance sign-off.

> **Disclaimer:** License metadata is sourced from `deps.dev` as factual input only and is not legal advice. Confirm license obligations with legal or compliance before adoption.

---

## 15. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Nothing prints after running `--output file.html` | Expected when `--output` writes to disk | Run `Test-Path .\file.html` then `Start-Process .\file.html` |
| `Start-Process` says file not found (`compare.htmlStart-Process`) | Command pasted twice on one line | Run `Start-Process .\compare.html` once |
| `ERROR [INVALID_TARGET]` | Missing ecosystem prefix or exact version | Use `ECOSYSTEM:NAME@VERSION`, e.g., `npm:lodash@4.17.21` |
| `ERROR [INVALID_CONFIG]` | Typo in YAML key, missing waiver field, or `warn > fail` | Check keys against Section 10; confirm waivers have `id`, `target`, one of `advisoryId`/`ruleId`, `owner`, `reason`, `expires` |
| `ERROR [SCHEMA_MISMATCH]` on `eval` | Old snapshot schema differs from policy `requiredSnapshotSchema` | Re-run `check` for a fresh `1.0` snapshot |
| `ERROR [UPSTREAM_API]` (HTTP `429` or `5xx`) | Rate limit or transient `deps.dev` outage | Retry later, reuse cache, or pass `--allow-errors` if fail-open is intentional |
| Stale vulnerability results | Cached snapshot still within 6-hour TTL | Pass `--no-cache` or delete `~/.depvet/cache/*.json` |
| `mvn javadoc:javadoc` output path not found | Maven plugin path differs by version | Check `target\reports\apidocs\index.html` or `target\site\apidocs\index.html` |
| `Unsupported class file major version` or compile failure | JDK older than 21 | Install JDK 21+ and verify `java -version` and `mvn -version` |


## 16. License

DepVet is released under the [MIT License](LICENSE). See the `LICENSE` file for the full text.