# Package review

Owning plugin: `plugin-packages`.

Use this when you have `package.json` or an npm, pnpm, or Yarn lockfile and want local package metadata review.

## Package manifest command

```bash
security-workbench workflows run package_manifest_review \
  --input-file fixtures/package-json/basic-package.json \
  --format pretty
```

## Lockfile command

```bash
security-workbench workflows run lockfile_review \
  --input-file fixtures/lockfiles/package-lock.json \
  --format pretty
```

## Review the output

Look at:

```text
Package Review
Package name/version
Script names
Dependency counts
Lockfile package count
Signals
Evidence
Limitations
```

## Export JSON

```bash
security-workbench workflows run package_manifest_review \
  --input-file fixtures/package-json/basic-package.json \
  --format json

security-workbench workflows run lockfile_review \
  --input-file fixtures/lockfiles/package-lock.json \
  --format json
```

## Limits

This does not install packages, execute scripts, inspect package tarballs, query vulnerability feeds, check maintainer reputation, validate provenance, score risk, or generate findings.

## Debug chains

```bash
security-workbench skills run parse_package_json \
  --input-file fixtures/package-json/basic-package.json \
  > /tmp/sw-package.parsed.json

security-workbench skills run review_package \
  --input-file /tmp/sw-package.parsed.json \
  --format pretty

security-workbench skills run parse_lockfiles \
  --input-file fixtures/lockfiles/package-lock.json \
  > /tmp/sw-lockfile.parsed.json

security-workbench skills run review_package \
  --input-file /tmp/sw-lockfile.parsed.json \
  --format pretty
```
