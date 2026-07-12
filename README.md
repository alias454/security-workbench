# Security Workbench

Security Workbench is a CLI workbench for repeatable security artifact tasks: parse, transform, normalize, review, and export.

Security Workbench is intended to grow from a CLI workbench into a shared runtime for evidence-backed skills and registered workflows. Future adapters such as REST API, local web UI, and MCP should reuse that runtime path rather than becoming separate analysis engines.

The current build is intentionally local and deterministic. Routine artifacts such as encoded blobs, URLs, headers, JSON, CSV, YAML, Dockerfiles, GitHub Actions workflows, scanner outputs, JWTs, and manifests should be parsed and normalized before deciding whether AI or external enrichment is needed.

```text
artifact or text blob
  → parse / transform
  → extract useful structure
  → review supported signals
  → score review attention
  → generate draft finding output
```

## Current status

Implemented:

```text
TypeScript monorepo
pnpm workspace
packages/schemas
packages/core
plugins/core-utilities
plugins/core-parsers
plugins/plugin-browser-extension
plugins/plugin-certificates
plugins/plugin-scanner-normalize
plugins/plugin-network-registries
plugins/plugin-mac-oui
plugins/plugin-url-triage
plugins/plugin-email
plugins/plugin-packages
plugins/plugin-sbom
plugins/core-reviewers
plugins/core-output
apps/cli
single-skill registry and runner
registered workflow registry and runner
workflow definition validation
CLI workflows list / run
runtime policy enforcement
safe bounded --input-file handling
runtime redaction helpers
shared safe pretty-output rendering
first-party workflow display models
bounded first-party workspace plugin manifest discovery
CLI plugins list / describe
plugin quality labels and local default/minimal profiles
persistent plugin enable/disable configuration plus per-invocation overrides
fixture-backed smoke script
```

Current interface:

```text
CLI only
```

Not implemented yet:

```text
dynamic plugin code loader
plugin install commands
external enrichment
REST API
web UI
MCP server
artifact and run persistence
```

## Install

Install dependencies:

```bash
pnpm install
```

Install the local checkout as the `security-workbench` CLI command:

```bash
pnpm cli:install-local
```

For development without installing the global command, use the repo-local shortcut:

```bash
pnpm sw workflows list --format table
```

## Common commands

Discovery:

```bash
security-workbench help
security-workbench list
security-workbench skills list
security-workbench workflows list --format table
security-workbench plugins list --format table
security-workbench plugins describe core-utilities
security-workbench plugins disable plugin-scanner-normalize
security-workbench plugins enable plugin-scanner-normalize
security-workbench plugins reset plugin-scanner-normalize
security-workbench plugins reset --all
security-workbench plugins list --profile minimal --format table
security-workbench skills list --profile minimal
security-workbench skills list --profile minimal --enable-plugin core-reviewers
security-workbench workflows list --disable-plugin core-reviewers
```

Run a single skill:

```bash
security-workbench skills run json_parse --input '{"ok":true}'
```

Run a registered workflow:

```bash
security-workbench workflows run jwt_review \
  --input-file fixtures/jwt/alg-none.jwt \
  --format pretty
```

For task-oriented commands, see `docs/USE_CASES.md` and `docs/recipes/README.md`.

Plugin state can be persisted locally:

```text
plugins enable <plugin>     persistently enable an installed, discovered plugin
plugins disable <plugin>    persistently disable an installed, discovered plugin
plugins reset <plugin>      remove one persisted override and follow the selected profile
plugins reset --all         remove all persisted plugin overrides
```

The local configuration is stored at `${XDG_CONFIG_HOME:-~/.config}/security-workbench/config.json`. Resetting the final override, or using `plugins reset --all`, removes the file. Unknown plugin names are rejected unless `reset` is clearing a stale configured entry; these commands never install packages or load arbitrary code.

Per-invocation controls remain available:

```text
--profile <profile>          select the default or minimal built-in profile
--enable-plugin <plugin>    enable a valid statically wired first-party plugin once
--disable-plugin <plugin>   disable a plugin once; invocation disable wins on conflict
```

Effective state is resolved in this order: selected profile, persisted local configuration, invocation enable, invocation disable. The default profile preserves the full current first-party capability set. The minimal profile enables `core-utilities`, `core-parsers`, and `core-output`. These controls affect registration only; they do not install code, dynamically import plugins, or grant network/filesystem permissions. Workflows whose required skills are unavailable are omitted from the executable workflow registry.

## Output formats

Security Workbench supports both machine-readable and human-readable output.

```text
--format json    complete structured run output; source of truth for automation
--format pretty  bounded human-readable view for CLI review and manual QA
```

JSON output is the authoritative contract for automation, chaining, tests, and future API/web/MCP adapters. It preserves the complete run envelope, runtime metadata, skill output, warnings, and errors.

Pretty output is presentation only. It is rendered through the shared output-view path in this order:

```text
1. plugin-provided output.display model
2. existing skill-specific CLI renderer for retained legacy/simple skills
3. common structured fallback for artifact/observed/signal shapes
4. flat key/value fallback for simple primitive outputs
5. sanitized compact JSON fallback
```

Registered workflow final outputs should provide authored `output.display` models so humans do not have to read raw nested JSON. The current registered workflows are covered by first-party display models:

```text
browser_extension_review     -> generate_browser_extension_finding
static_analysis_triage       -> generate_static_analysis_triage_summary
certificate_review           -> review_certificate
jwt_review                   -> review_jwt
sbom_review                  -> review_sbom
package_manifest_review      -> review_package
lockfile_review              -> review_package
```

Display models are declarative presentation data. Plugins return rows, bullet sections, and bounded tables; the CLI validates and renders them safely. Display content is treated as untrusted. The renderer does not execute commands, read files, fetch URLs, expand templates, import callbacks, render raw HTML, or create clickable links. Rendered strings are bounded, sanitized, redacted, and defanged before they are written to the terminal.

For plugin author guidance, see `docs/plugins/README.md` and `docs/plugins/MAINTENANCE.md`.

## Current completed chains

The first registered artifact-to-finding workflow is browser extension permission review:

```text
parse_browser_extension_manifest
  → review_browser_extension_permissions
  → score_browser_extension_risk
  → generate_browser_extension_finding
```

The second registered workflow is static-analysis triage:

```text
parse_sarif
  → review_static_analysis_results
  → score_static_analysis_attention
  → generate_static_analysis_triage_summary
```

Additional registered parser-to-reviewer workflows cover unambiguous local review chains:

```text
parse_pem_certificate
  → review_certificate

parse_jwt
  → review_jwt

parse_sbom
  → review_sbom

parse_package_json
  → review_package

parse_lockfiles
  → review_package
```

Additional local chain examples are available as individual skill runs:

```text
lookup_ip_prefix_membership_local
  → review_prefix_membership

lookup_asn_membership_local
  → review_asn_membership
```

Domain behavior is documented in the owning `docs/plugins/plugin-*.md` file; shared parser, reviewer, scoring, and output behavior remains in the core plugin docs.

## Validation

```bash
pnpm build
pnpm test
pnpm typecheck:test
./security-workbench-full-smoke.sh
```

Smoke can also be run by explicit section when validating an isolated area:

```bash
./security-workbench-full-smoke.sh --list-sections
./security-workbench-full-smoke.sh --section plugin:network-registries
```

## Security scanning

Security Workbench has a Semgrep baseline for local SAST validation. The baseline focuses on implementation findings and intentionally excludes fixture/test artifacts that contain synthetic attacker-shaped inputs.

See `docs/SECURITY_MODEL.md` for the Semgrep command, expected result, and exclusion rationale.

## Documentation

- [`docs/ENGINEERING.md`](docs/ENGINEERING.md) — runtime, repo layout, implementation rules
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — current backlog and implementation order
- [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) — trust boundaries, privacy, exposure, output safety
- [`docs/FIXTURES.md`](docs/FIXTURES.md) — fixture policy and inventory
- [`docs/USE_CASES.md`](docs/USE_CASES.md) — quick map from artifact to command
- [`docs/recipes/README.md`](docs/recipes/README.md) — copy/paste workflow recipes
- [`docs/plugins/README.md`](docs/plugins/README.md) — plugin and skill inventory
- [`docs/plugins/*.md`](docs/plugins/) — per-plugin behavior and limits

## Security posture

Default posture:

```text
network disabled unless explicitly enabled
persistence disabled unless explicitly enabled
redaction enabled by default
external binaries denied by default
plugin-owned filesystem access denied by default
API/web/MCP exposure not implemented
```

Local means control-owned: artifacts stay inside the user's security boundary until external analysis is explicitly justified.
