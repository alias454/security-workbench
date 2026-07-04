# Recipes

Recipes are copy/paste examples for common Security Workbench tasks.

Use workflows when they exist. Use manual skill chains when a registered workflow does not exist yet or when debugging an intermediate step.

## Setup

Install the local CLI once from the repo root:

```bash
pnpm cli:install-local
```

For development without installing the global command:

```bash
pnpm sw workflows list --format table
```

## Recipes

| Recipe | Use when you have |
|---|---|
| [Browser extension review](browser-extension-review.md) | WebExtensions-style manifest JSON |
| [Static-analysis triage](static-analysis-triage.md) | SARIF scanner output |
| [Certificate review](certificate-review.md) | PEM certificate text |
| [JWT review](jwt-review.md) | JWT string or file |
| [SBOM review](sbom-review.md) | CycloneDX or SPDX SBOM JSON |
| [Package review](package-review.md) | `package.json` or lockfile |
| [URL review](url-review.md) | defanged URLs or suspicious URL text |
| [Email header review](email-header-review.md) | raw email headers |
| [Security headers review](security-headers-review.md) | HTTP response headers |

## How to read a recipe

Each recipe answers:

```text
what to run
what to review in the output
how to export JSON
what the recipe does not prove
```

Recipes should stay short. Detailed field behavior belongs in plugin docs.
