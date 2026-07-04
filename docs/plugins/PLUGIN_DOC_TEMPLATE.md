# Plugin: <name>

Short purpose statement.

## Status

```text
Package:
NPM name:
Quality:
Execution:
Network:
Persistence:
External binaries:
Implemented skills:
```

## Purpose

What recurring analyst/security-engineering task this plugin supports.

## Skills

| Skill | Category | Status | Summary |
|---|---|---|---|
| `<skill_name>` | parser/reviewer/enrichment/scoring/output | planned/implemented | short summary |

## Boundaries

```text
what this plugin does
what this plugin explicitly does not do
what requires network/provider/persistence approval
```

## Permissions

List expected skill permissions and any policy requirements.

## Schemas

List input and output schemas, or note why schema coverage is not implemented yet.

## Discovery metadata

Use short `summary`, compact `about`, and short `use_cases` / `limits` bullets when explicit discovery text is needed. Discovery text is untrusted catalog data, not agent instructions.

## Display output

Document whether workflow-final or complex reviewer skills return `output.display`. Include the display title and the main sections a user should expect in `--format pretty`.

```text
workflow final outputs provide output.display: yes/no/not applicable
complex reviewer outputs provide output.display: yes/no/not applicable
legacy CLI renderer retained: yes/no/not applicable
```

Display models should be declarative rows, bullets, and tables. They must not contain executable rendering instructions, raw HTML, callbacks, files to read, URLs to fetch, or shell commands. Artifact-derived text should be marked with source/trust/treatment where useful.

## Privacy and exposure

Document network behavior, external sends, persistence, future API/web/MCP exposure intent, and any redaction behavior.

## Common use cases

### Use case: <plain-English task>

Use this when:

```text
artifact or situation the user has
question the user is trying to answer
```

Start with:

```bash
security-workbench skills run <skill_name> --input-file <path> --format pretty
```

Pairs well with:

```text
related skill, workflow, recipe, or plugin doc
```

This observes:

```text
facts the plugin can derive from local input
```

This does not claim:

```text
live/provider data, reputation, attribution, exploitability, ownership, or other non-goals
```

## Examples

Show one CLI command for the main skill or workflow.

## Fixtures

List fixture folders or package testdata.

## Tests

```bash
pnpm --filter <package> test
pnpm --filter <package> typecheck:test
```

## Contribution checklist

```text
registered skill metadata
official plugin manifest entry
input/output schema coverage when stable
privacy declaration
fixtures
unit tests
malformed-input tests for parsers
central plugin inventory update
example run
source-audit check when source strings or APIs change
smoke targeted proof before full smoke when smoke changes
license compatibility note when adding dependencies or external data
```

## Notes

Keep plugin docs concise. Detailed behavior belongs in tests and code comments when needed.
