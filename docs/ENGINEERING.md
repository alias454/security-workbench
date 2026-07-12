# Engineering Context

This is the primary implementation handoff document for future work.

## Current implementation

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
```

Current interface:

```text
CLI only
```

Current capability:

```text
single-skill registry and runner
registered workflow registry and runner
workflow definition validation
runtime policy enforcement
input size enforcement
redaction helpers
safe bounded CLI --input-file handling
CLI skills list / describe / run
CLI workflows list / run
JSON, table, TSV, and pretty output where supported
fixture-backed smoke coverage
source audit in full smoke script
```

Current skill inventory is canonical in:

```text
docs/plugins/README.md
docs/plugins/core-utilities.md
docs/plugins/core-parsers.md
docs/plugins/plugin-browser-extension.md
docs/plugins/plugin-certificates.md
docs/plugins/plugin-scanner-normalize.md
docs/plugins/plugin-network-registries.md
docs/plugins/plugin-mac-oui.md
docs/plugins/plugin-url-triage.md
docs/plugins/plugin-email.md
docs/plugins/plugin-packages.md
docs/plugins/plugin-sbom.md
docs/plugins/core-reviewers.md
docs/plugins/core-output.md
```

Avoid duplicating volatile skill counts outside plugin docs unless needed for a release note.

## Repo layout

```text
packages/schemas   shared contracts and safe JSON parse helpers
packages/core      runtime, registry, policy, input limits, redaction, runner
plugins/*          skill implementations, tests, and plugin docs
apps/cli           argument parsing, input acquisition, runtime call, formatting
fixtures/          fake shared inputs for docs, smoke tests, and demos
docs/              engineering, roadmap, security model, fixtures, plugin docs
```

The CLI must remain a thin adapter. Analysis logic belongs in plugins.

## Core flow

Target model:

```text
Artifact → Skill → Signal → Evidence → Risk Score → Finding / Export
```

The same analysis path should be reused by the CLI, future workflow runner, REST API, local web UI, and MCP adapters. Adapters acquire input and render output; skills and workflows own analysis behavior.

Current implementation covers local transform, parser, reviewer, scoring, output/export skills, registered workflows, and workflow definition validation. General pipeline/DAG execution, web/API/MCP adapters, persistence, and enrichment are future work.

Design rule:

```text
Parsers observe.
Reviewers interpret.
Scorers prioritize.
Findings publish.
```

## Runtime policy

Default policy:

```yaml
allow_network: false
persist_inputs: false
redact_secrets: true
max_artifact_size_mb: 10
approved_sinks: []
```

Implemented skills are local-only. Network-capable, filesystem-capable, persistent, provider-backed, or external-binary skills must be added explicitly and gated by policy.

## CLI input model

```text
--input       passes one string to the runtime
--input-file  CLI reads one bounded UTF-8 file, then passes one string to the runtime
```

`--input-file` is adapter input acquisition. It does not grant plugin filesystem permission.

Current file controls:

```text
reject both --input and --input-file together
reject neither
open file before measuring
fstat the opened file handle
reject non-regular files
read at most maxBytes + 1 from the opened handle
reject oversize files before or during read
valid UTF-8 only
no globbing
no recursive reads
no archive extraction
```

## Skill categories

Current:

```text
transform
parser
reviewer
scoring
output
```

Planned:

```text
enrichment
```

## Plugin model

Current:

```text
official plugins wired directly by CLI
plugin manifest schema contract exists in packages/schemas
bounded first-party workspace manifest discovery exists in packages/core
CLI plugin list/describe consumes discovery records without loading discovered entrypoints
dynamic plugin code loading is not implemented
plugin install/search/update not implemented
third-party plugin execution not enabled
```

Plugin ownership rules:

```text
core-utilities: small deterministic transforms and shared text/indicator/URL helpers
core-parsers: generic local artifact/document parsers
plugin-network-registries: local ASN and IP prefix registry artifacts
plugin-mac-oui: local MAC address and OUI registry artifacts
plugin-url-triage: local URL extraction, credential-safe parsing, and structural review
plugin-email: local email header parsing and evidence-backed routing/authentication review
plugin-certificates: local PEM certificate parsing, metadata review, and workflow ownership
plugin-packages: local package manifest and lockfile parsing, package review, and workflow ownership
plugin-sbom: local CycloneDX/SPDX parsing, inventory-quality review, and workflow ownership
packages/core: generic runtime contracts and shared runtime helpers
packages/schemas: shared schemas, types, and generic evidence/signal structures
reviewer plugins: evidence-backed interpretation
scoring plugins: prioritization
output plugins: export/finding generation
enrichment plugins: explicit external disclosure or local registry lookup
domain plugins: focused first-party or external capability packs
```

Shared primitive rule:

```text
If a function is required by more than one domain plugin, it belongs in core.
Promote shared helpers instead of importing from sibling domain plugins.
Avoid duplicated helper implementations and circular domain dependencies.
```

Default destinations:

```text
generic runtime contracts                 -> packages/core
shared schemas and types                  -> packages/schemas
deterministic text/indicator/URL helpers  -> plugins/core-utilities
generic artifact parsers                  -> plugins/core-parsers
SBOM parsing and inventory-quality review  -> plugins/plugin-sbom
generic evidence/signal helpers           -> packages/schemas or packages/core
```

Domain plugin dependency rule:

```text
domain plugins may depend on packages/core, packages/schemas, core-utilities, and generic core-parser outputs
domain plugins should not depend on sibling domain plugins
helpers needed by multiple domain plugins should be promoted, documented as shared primitives, and tested at the core layer
```

Plugin installation is a trust decision. Manifest metadata is not a sandbox. Validation checks and quality labels are signals, not proof that plugin code is safe. Quality labels describe maturity only and remain distinct from trust tier, validity, enablement, and policy state.

## Plugin manifest schema direction

The shared plugin manifest schema contract lives in `packages/schemas`. It defines the stable shape for future first-party and external plugin manifests, including identity, package name, version, entrypoint declaration, trust tier, quality label, capability modes, permissions, exposure declaration, skills, optional workflows, docs, owned paths, and dependencies.

The schema is not a loader. It does not discover packages, import code, enforce policy, or enable third-party execution. Workspace discovery is a separate runtime operation that consumes this contract.

Manifest validation should fail closed:

```text
invalid manifest -> plugin capabilities are unavailable
missing required field -> plugin capabilities are unavailable
unsupported capability mode -> plugin capabilities are unavailable
invalid permissions/exposure declaration -> plugin capabilities are unavailable
```

Official first-party workspace plugin manifests use this schema and are validated by schema tests. Manifest tests also validate safe entrypoint declaration syntax, scheme/URL-like entrypoint rejection, and duplicate skill-name detection.

`discoverWorkspacePlugins` in `packages/core` now discovers direct child plugin directories under `plugins/`, reads each manifest with explicit plugin-count and byte limits, requires valid UTF-8 and JSON, applies the existing schema and entrypoint-declaration checks, verifies that the declared runtime entrypoint exists inside the plugin directory, and reports duplicate plugin names, package names, and skill names. Discovery returns structured records and diagnostics in deterministic directory order.

Workspace discovery does not import or execute plugin code, install packages, or enable third-party plugins. `plugins list` and `plugins describe` render discovery plus effective local registration state. The CLI resolves the catalog by searching upward from the installed CLI module location first, then the invocation directory as a fallback, for a recognized Security Workbench package root with a non-symlinked `plugins/` directory. This supports source workspaces and packaged CLI distributions that bundle first-party manifests without coupling discovery to one compiled path. Human-readable renderers bound and sanitize manifest-authored text; JSON describe output preserves the complete bounded manifest record. Official plugin code remains statically imported. Validated profile, persisted configuration, and invocation override state filters which statically wired skills enter the registry; no discovered entrypoint is dynamically imported. Official manifests currently use the `beta` quality label, which is visible in plugin list and describe output.

### Discovery metadata contract

Skill and workflow discovery metadata is optional presentation data used by list and describe surfaces. Runtime skill metadata may declare:

```text
summary
about
use_cases
limits
```

Workflow discovery metadata may additionally declare:

```text
inputs
output
```

When explicit discovery metadata is absent, the CLI derives bounded fallback text from the registered skill or workflow name, category, and description. Explicit metadata should be concise and should improve selection and understanding without duplicating full plugin documentation.

Discovery metadata does not alter:

```text
registration
profile membership
permissions
exposure
runtime policy
workflow steps
execution input or output
```

Manifest skill and workflow declarations may carry the same discovery fields for catalog consistency, but they do not override the metadata on the statically registered runtime skill or workflow. Discovery text is untrusted presentation data, not an instruction channel. Human-readable list, describe, table, and TSV output uses bounded safe rendering. Plugin JSON describe output preserves the complete bounded manifest record for machine-readable inspection.

When a plugin skill is added, removed, renamed, or materially changes output shape, update the plugin source export, `skills` array, official manifest, plugin docs, central inventory, relevant fixtures, and tests together. Use `docs/plugins/MAINTENANCE.md` as the canonical maintenance checklist.


Local profile definitions are bounded, validated against the discovered workspace plugin set, and reject duplicate names, duplicate membership entries, stale plugin references, and unknown selected profiles. Current built-in profiles are:

```text
default -> every official first-party workspace plugin
minimal -> core-utilities, core-parsers, and core-output
```

Profiles are curated registration intent, not trust or permission grants. The selected profile now supplies the default effective registration set for plugin, skill, and workflow commands.

## Plugin enable/disable behavior

Plugin enablement is runtime registration control. Persisted plugin selection is local operator configuration; it is not trust, sandboxing, installation, skill persistence, or permission granting.

Current behavior:

```text
default profile -> every valid official first-party workspace plugin
minimal profile -> core-utilities, core-parsers, and core-output
selected profile -> initial registration set
plugins enable <plugin> -> persistently enable a known discovered plugin
plugins disable <plugin> -> persistently disable a known discovered plugin
plugins reset <plugin> -> remove one persisted override and return to profile selection
plugins reset --all -> remove every persisted plugin override
--enable-plugin -> enable a valid statically wired official plugin for one invocation
--disable-plugin -> disable a plugin for one invocation and win over invocation enable
invalid or missing manifest -> plugin remains unavailable
```

Local state is stored at `${XDG_CONFIG_HOME:-~/.config}/security-workbench/config.json` using a narrow versioned schema. Reads are bounded and schema validated. The config file must be a regular non-symlink file. Writes use a same-directory temporary file, mode `0600`, file sync, and atomic rename. Unknown plugin names fail closed for enable/disable. Reset may remove a stale configured name that is no longer discovered. These commands never install packages or dynamically load code. Resetting the final override removes the configuration file.

Effective registration precedence is:

```text
selected profile
-> persisted local configuration
-> invocation --enable-plugin
-> invocation --disable-plugin
```

The CLI keeps static first-party imports, verifies that each enabled manifest's declared skills match the imported runtime skills, registers only enabled plugin skills, and registers only workflows whose required skills are available.

```text
disabled plugin -> do not register its skills
dependent workflow -> omit from executable workflow registry
enablement -> does not grant network, filesystem, persistence, external binary, or exposure permissions
disablement -> removes capability from registration, not from disk
```

### Profile and state visibility contract

Plugin list and describe output retains every discovered workspace record, including disabled and invalid plugins, so local registration decisions remain inspectable. The machine-readable state includes:

```text
profile_name
profile_included
configured_enabled
configured_disabled
configured_state
explicitly_enabled
explicitly_disabled
invocation_override
selection_reason
status_source
selection_notes
state
enabled
```

Validity is a gate: invalid or missing manifests remain unavailable regardless of profile, persisted configuration, or invocation enable requests. For valid plugins, profile membership supplies the initial state, persisted local configuration is applied next, invocation enable may add a statically wired plugin for one command, and invocation disable is applied last and wins on conflict.

Command visibility follows effective registration:

```text
plugins list/describe -> all discovered plugin records plus effective state
skills list/describe/run -> only skills from enabled valid plugins
workflows list/describe/run -> only workflows whose required skills are registered
```

Effective plugin states are:

```text
enabled
disabled
invalid
blocked_by_policy
missing_or_invalid_manifest
```

`blocked_by_policy` is reserved for later policy-state integration. External or third-party plugins remain unsupported and should eventually default disabled until explicitly approved after source, manifest, permission, and trust review.

## Pipeline direction

The current workflow runner supports narrow registered workflows. Workflow definitions are validated at registration for required fields, duplicate step IDs, known skill names, and `input_from` references. A step linked to a previous step receives that previous step's `output`, not the full `SkillRunResult` wrapper. General pipeline/DAG execution is not implemented.

Pipeline classes:

```text
transform recipe: clean, decode, extract, normalize, export
review pipeline: parse, preserve evidence, review, score, finding/export
enrichment pipeline: parse, approve disclosure, enrich, review, score, export
```

Keep narrow registered workflows until the first local CLI product shape is stable. Candidate workflows and implementation order are tracked in `docs/ROADMAP.md`.

The root smoke runner supports explicit section selectors with `--list-sections` and `--section <name>`. Full smoke remains the default behavior. This is phase-one selectivity only: plugin smoke manifests, plugin-owned smoke fixtures, changed-path detection, and third-party plugin smoke execution remain deferred.

## Future adapters

Planned later:

```text
REST API
web UI
MCP server
```

All future adapters must use the same runtime path and fail closed on missing or unreviewed exposure metadata. Expose workflow-level tools before broad raw-skill exposure. MCP should wrap stable workflows first and should not become a separate analysis engine.

## Validation commands

```bash
pnpm build
pnpm test
pnpm typecheck:test
./security-workbench-full-smoke.sh
```

For targeted smoke work:

```bash
./security-workbench-full-smoke.sh --list-sections
./security-workbench-full-smoke.sh --section plugin:network-registries
```

For targeted package work:

```bash
pnpm --filter @security-workbench/core-parsers test
pnpm --filter @security-workbench/core-parsers typecheck:test
pnpm --filter @security-workbench/core-utilities test
pnpm --filter @security-workbench/cli test
```

## Engineering rules

```text
keep core small
keep skills deterministic unless explicitly declared otherwise
keep parser output free of risk claims
preserve observed vs inferred separation
redact obvious secrets by default
add malformed-input and worst-case input tests for parsers
avoid direct `JSON.stringify` on arbitrary untrusted runtime outputs; use graph-safe serializers
avoid parser hot paths that rescan whole artifacts per match; prefer linear scans or precomputed indexes
update owning plugin docs when skill behavior changes
update roadmap when implementation priority changes
move completed roadmap detail into README/plugin docs instead of leaving stale task lists
run the full gate before release or public push
```
