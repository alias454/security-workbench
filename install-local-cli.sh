#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cli_dir="$repo_root/apps/cli"

cd "$cli_dir"

pnpm build
pnpm add -g .

if ! command -v security-workbench >/dev/null 2>&1; then
    {
        printf '%s\n' 'Installed the CLI, but `security-workbench` is not on PATH.'
        printf '%s\n' ''
        printf '%s\n' 'Run:'
        printf '%s\n' '  pnpm setup'
        printf '%s\n' ''
        printf '%s\n' 'Then restart your shell and try again.'
    } >&2

    exit 1
fi

printf '%s\n' 'Installed:'
command -v security-workbench

printf '\n'
security-workbench workflows list --format table
