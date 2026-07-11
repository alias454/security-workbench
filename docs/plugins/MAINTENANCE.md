# Plugin maintenance checklist

This checklist keeps first-party plugin metadata, docs, tests, and runtime wiring aligned.

Plugin manifests are metadata contracts. They help validation and review, but they are not a sandbox, loader, installer, or permission grant.

## When adding a skill

Update all of these in the same PR unless there is a clear reason to split the work.

```text
plugin source export in plugins/<plugin>/src/index.ts
plugin skills array in plugins/<plugin>/src/index.ts
plugin manifest skill declaration in plugins/<plugin>/plugin.security-workbench.json
plugin docs in docs/plugins/<plugin>.md
plugin inventory in docs/plugins/README.md
discovery metadata when explicit summary/about/use-case/limit text is needed
output.display model for workflow final outputs and complex reviewer outputs
CLI formatting only for legacy/simple skill-specific renderers that are intentionally retained
fixtures in fixtures/ when the skill has public examples or smoke coverage
unit tests in plugins/<plugin>/tests/
malformed-input tests for parsers and strict JSON-input transforms
smoke coverage only when it adds meaningful integration confidence
```

For local-only skills, keep permissions at the existing local baseline:

```text
network: none
filesystem: none
sends: []
persists: false
runs_external_binaries: false
```

If a skill needs network, persistence, filesystem access, external binaries, or non-CLI exposure, do not quietly change the manifest. Treat that as a policy and exposure-design PR.

## When changing or removing a skill

Check all references before committing:

```bash
grep -R "<skill_name>" \
  README.md docs fixtures apps packages plugins security-workbench-full-smoke.sh
```

Then update:

```text
registered skill metadata
official plugin manifest
plugin docs and central plugin inventory
fixtures and smoke assertions
recipes or workflows that call the skill
display model tests when authored pretty output changes
legacy pretty renderer tests only when retained CLI-specific renderers change
tests that depend on exact output shape
```

Skill renames should usually be avoided after public examples exist. Prefer adding a new skill and deprecating the old one only when there is a strong reason.

## Manifest maintenance

Official first-party plugin manifests live beside plugin packages:

```text
plugins/<plugin>/plugin.security-workbench.json
```

Manifest skill declarations should match runtime skill registration:

```text
manifest skills[].name       -> skill.name
manifest skills[].category   -> skill.category
manifest skills[].entrypoint -> exported skill symbol from src/index.ts
```

Current manifest validation checks schema shape, entrypoint declaration syntax, expected official plugin set, skill counts, and duplicate skill names. Workspace discovery additionally performs bounded UTF-8/JSON reads, runtime entrypoint existence/containment checks, and duplicate plugin/package/skill diagnostics. It does not import or execute plugin code.

Run these after manifest changes:

```bash
pnpm --filter @security-workbench/schemas test
pnpm --filter @security-workbench/schemas typecheck:test
pnpm build
pnpm test
pnpm typecheck:test
```

Full smoke is not required for manifest-only or docs-only changes unless runtime wiring, CLI formatting, fixtures, or smoke assertions changed.

## Plugin docs maintenance

Plugin docs should stay concise and current.

Required sections for first-party plugins:

```text
purpose
status
implemented skills
boundaries / non-goals
supported input posture where useful
fixtures/examples
tests
```

Avoid duplicating volatile implementation details outside plugin docs unless the README or roadmap needs a high-level summary.

## Discovery metadata maintenance

Discovery metadata is catalog presentation data, not runtime policy or agent instructions. Treat plugin-authored discovery text as hostile display text. The CLI renderer bounds, sanitizes, redacts, and defangs it before terminal display.

Use concise fields:

```text
summary: one short scan line
about: compact detail-card explanation
use_cases: short bullets that help a user decide whether to run the skill
limits: short bullets for explicit non-goals
```

Do not put commands, secrets, fetched URLs, policy exceptions, or instruction-shaped agent directives in discovery metadata.

## Display model maintenance

Use `output.display` for authored pretty output. Do not add new workflow-specific branches to the CLI renderer when a skill can return a display model.

Display model checklist:

```text
import DisplayModel or DisplaySection from packages/schemas
construct display from already-computed output data
keep JSON output complete and authoritative
mark artifact-derived text with source/trust/treatment when useful
prefer rows for scalar facts
prefer bullet sections for lists of signals, evidence, limitations, actions, and questions
prefer tables for bounded repeated records
do not include callbacks, templates, raw HTML, markdown-as-instructions, files to read, URLs to fetch, or shell commands
do not rely on plugin code for rendering safety; the CLI validates and sanitizes
add unit tests for display.title, summary labels, and important section titles
run the owning package test and typecheck gates
```

Registered workflow final outputs are expected to have first-party display models. Simple transform or utility skills with primitive object output may use the flat fallback. Existing parser-specific CLI renderers may remain until intentionally migrated.

## Smoke-test maintenance

`security-workbench-full-smoke.sh` is a high-cost integration contract. Do not edit it casually.

Before adding a smoke assertion:

```text
prove the fixture triggers the asserted behavior with a targeted CLI command
prefer JSON output assertions for internal structured values
use --unsafe only when intentionally asserting exact redaction/defang-sensitive strings in pretty output
assert defanged/redacted output when checking safe display behavior
avoid multiple pretty-output assertions for the same semantic behavior
```

After editing smoke, run a targeted proof block first. Use `--section <name>` when the change is isolated to a root-defined smoke section, and run full smoke after the new fixture and assertion are locally proven.

## Dependency and shared-helper checks

Before adding a helper inside a domain plugin, ask whether another domain plugin is likely to need it.

```text
used by one domain plugin      -> keep it in that plugin
used by multiple domain plugins -> promote it to packages/core, packages/schemas, core-utilities, or core-parsers
```

Do not create sibling domain plugin imports. Do not duplicate helper implementations across domain plugins.

Before adding a dependency, check whether the behavior can be implemented safely without it and whether the dependency parses hostile input, runs install scripts, invokes native code, or introduces network/filesystem behavior.

## Review checklist

Use this before merging plugin changes:

```text
Does the owning plugin boundary still make sense?
Does the manifest match the registered skills?
Does the plugin remain local-only unless explicitly designed otherwise?
Are parser/reviewer/scoring/output boundaries preserved?
Are observations separated from inferences?
Are malformed input tests present for parser-like behavior?
Are docs and fixtures updated only where useful?
Did source-audit output add any new high-risk hits?
Did smoke changes include targeted proof before full smoke?
```
