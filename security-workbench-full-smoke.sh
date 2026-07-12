#!/usr/bin/env bash
set -u

# SMOKE_OUTPUT_MODE_PATCH=compact-v1
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
START_EPOCH="$(date +%s)"
VERBOSE=0
OUT=""
LIST_SECTIONS=0
SELECTED_SECTIONS=()
SMOKE_SECTIONS=(
  core
  workflows
  plugin:core-utilities
  plugin:core-parsers
  plugin:network-registries
  plugin:mac-oui
  plugin:url-triage
  plugin:email
  plugin:certificates
  plugin:packages
  plugin:sbom
  plugin:core-reviewers
  plugin:browser-extension
  plugin:scanner-normalize
  plugin:core-output
  source-audit
)

section_known() {
  local requested="$1"
  local section
  for section in "${SMOKE_SECTIONS[@]}"; do
    if [[ "$section" == "$requested" ]]; then
      return 0
    fi
  done
  return 1
}

print_sections() {
  local section
  for section in "${SMOKE_SECTIONS[@]}"; do
    printf '%s
' "$section"
  done
}

add_selected_section() {
  local requested="$1"
  if [[ -z "$requested" ]]; then
    printf 'Missing section name.
' >&2
    exit 2
  fi
  if ! section_known "$requested"; then
    printf 'Unknown section: %s
' "$requested" >&2
    printf 'Known sections:
' >&2
    print_sections >&2
    exit 2
  fi
  SELECTED_SECTIONS+=("$requested")
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --verbose)
      VERBOSE=1
      ;;
    --list-sections)
      LIST_SECTIONS=1
      ;;
    --section)
      shift
      if [[ $# -eq 0 ]]; then
        printf 'Missing value for --section.
' >&2
        exit 2
      fi
      add_selected_section "$1"
      ;;
    --section=*)
      add_selected_section "${1#--section=}"
      ;;
    --help|-h)
      cat <<'USAGE'
Usage: ./security-workbench-full-smoke.sh [output-file] [--verbose] [--list-sections] [--section <name>]

Default mode runs every smoke section, writes the full smoke log to the output
file, and prints compact colored progress to the terminal. Use --verbose to also
stream full command logs to the terminal.

Section mode runs only the selected section. Repeat --section to run multiple
sections. Use --list-sections to show supported section names.
USAGE
      exit 0
      ;;
    --*)
      printf 'Unknown option: %s
' "$1" >&2
      exit 2
      ;;
    *)
      if [[ -n "$OUT" ]]; then
        printf 'Unexpected extra argument: %s
' "$1" >&2
        exit 2
      fi
      OUT="$1"
      ;;
  esac
  shift
done

if [[ "$LIST_SECTIONS" -eq 1 ]]; then
  print_sections
  exit 0
fi

OUT="${OUT:-smoke-results-${TIMESTAMP}.txt}"
TMP_ROOT="$(mktemp -d -t security-workbench-smoke.XXXXXX)"
export XDG_CONFIG_HOME="$TMP_ROOT/xdg-config"
REPO_ROOT="$(pwd)"
FIXTURES_ROOT="$REPO_ROOT/fixtures"

PASS_COUNT=0
FAIL_COUNT=0
EXPECTED_FAIL_PASS_COUNT=0
EXPECTED_FAIL_FAIL_COUNT=0
ASSERT_PASS_COUNT=0
ASSERT_FAIL_COUNT=0

cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

color_enabled() {
  [[ -t 1 && -z "${NO_COLOR:-}" ]]
}

if color_enabled; then
  RED=$'[31m'
  GREEN=$'[32m'
  YELLOW=$'[33m'
  BLUE=$'[34m'
  BOLD=$'[1m'
  RESET=$'[0m'
else
  RED=""
  GREEN=""
  YELLOW=""
  BLUE=""
  BOLD=""
  RESET=""
fi

log() {
  if [[ "$VERBOSE" -eq 1 ]]; then
    printf '%s
' "$*" | tee -a "$OUT"
  else
    printf '%s
' "$*" >>"$OUT"
  fi
}

log_section() {
  log ""
  log "================================================================================"
  log "$1"
  log "================================================================================"
}

CURRENT_SECTION="core"

smoke_section() {
  CURRENT_SECTION="$1"
  log_section "SECTION: $CURRENT_SECTION"
}

section_is_selected() {
  local section="$1"
  local selected
  if [[ "${#SELECTED_SECTIONS[@]}" -eq 0 ]]; then
    return 0
  fi
  for selected in "${SELECTED_SECTIONS[@]}"; do
    if [[ "$selected" == "$section" ]]; then
      return 0
    fi
  done
  return 1
}

should_run_current_section() {
  section_is_selected "$CURRENT_SECTION"
}

render_command() {
  printf '$'
  for arg in "$@"; do
    printf ' %q' "$arg"
  done
  printf '
'
}

terminal_header() {
  if [[ "$VERBOSE" -eq 0 ]]; then
    printf '%s
' "${BOLD}Security Workbench smoke test${RESET}"
    printf 'timestamp=%s
' "$TIMESTAMP"
    printf 'output_file=%s
' "$OUT"
    printf '
'
  fi
}

terminal_status() {
  local status="$1"
  local name="$2"
  local color=""

  if [[ "$VERBOSE" -eq 1 ]]; then
    return
  fi

  case "$status" in
    PASS|PASS_EXPECTED_FAILURE|PASS_ASSERT_PATTERN_FOUND|PASS_ASSERT_PATTERN_NOT_FOUND|PASS_NO_UNEXPECTED_HITS)
      color="$GREEN"
      ;;
    FAIL|FAIL_EXPECTED_FAILURE_DID_NOT_FAIL|FAIL_ASSERT_COMMAND_FAILED|FAIL_ASSERT_PATTERN_FOUND|FAIL_ASSERT_PATTERN_NOT_FOUND|FAIL_UNEXPECTED_HITS)
      color="$RED"
      ;;
    *)
      color="$YELLOW"
      ;;
  esac

  printf '%b[%s]%b %s
' "$color" "$status" "$RESET" "$name"
}

format_duration() {
  local total="$1"
  local minutes=$((total / 60))
  local seconds=$((total % 60))
  if [[ "$minutes" -gt 0 ]]; then
    printf '%dm %02ds' "$minutes" "$seconds"
  else
    printf '%ds' "$seconds"
  fi
}

terminal_summary() {
  local overall="$1"
  local total_fails="$2"
  local elapsed_seconds="$3"
  local duration
  duration="$(format_duration "$elapsed_seconds")"

  if [[ "$VERBOSE" -eq 0 ]]; then
    printf '
%s
' "${BOLD}Summary${RESET}"
    printf '%s
' "-------"
    printf 'normal:            %s pass / %s fail
' "$PASS_COUNT" "$FAIL_COUNT"
    printf 'expected failures: %s pass / %s fail
' "$EXPECTED_FAIL_PASS_COUNT" "$EXPECTED_FAIL_FAIL_COUNT"
    printf 'assertions:        %s pass / %s fail
' "$ASSERT_PASS_COUNT" "$ASSERT_FAIL_COUNT"
    printf 'duration:          %s
' "$duration"
    printf 'output_file:       %s
' "$OUT"
    if [[ "$total_fails" -eq 0 ]]; then
      printf 'overall:           %b%s%b
' "$GREEN" "$overall" "$RESET"
    else
      printf 'overall:           %b%s%b
' "$RED" "$overall" "$RESET"
    fi
  else
    printf '
Smoke test complete: %s
Results written to: %s
Duration: %s
' "$overall" "$OUT" "$duration"
  fi
}

run_ok() {
  if ! should_run_current_section; then
    return
  fi
  local name="$1"
  shift
  log_section "RUN: $name"
  if [[ "$VERBOSE" -eq 1 ]]; then
    render_command "$@" | tee -a "$OUT"
  else
    render_command "$@" >>"$OUT"
  fi
  "$@" >>"$OUT" 2>&1
  local rc=$?
  log ""
  log "exit_code=$rc"
  if [[ $rc -eq 0 ]]; then
    log "RESULT=PASS"
    PASS_COUNT=$((PASS_COUNT+1))
    terminal_status "PASS" "$name"
  else
    log "RESULT=FAIL"
    FAIL_COUNT=$((FAIL_COUNT+1))
    terminal_status "FAIL" "$name"
  fi
}

run_expect_fail() {
  if ! should_run_current_section; then
    return
  fi
  local name="$1"
  shift
  log_section "RUN EXPECTED FAILURE: $name"
  if [[ "$VERBOSE" -eq 1 ]]; then
    render_command "$@" | tee -a "$OUT"
  else
    render_command "$@" >>"$OUT"
  fi
  "$@" >>"$OUT" 2>&1
  local rc=$?
  log ""
  log "exit_code=$rc"
  if [[ $rc -ne 0 ]]; then
    log "RESULT=PASS_EXPECTED_FAILURE"
    EXPECTED_FAIL_PASS_COUNT=$((EXPECTED_FAIL_PASS_COUNT+1))
    terminal_status "PASS" "expected failure: $name"
  else
    log "RESULT=FAIL_EXPECTED_FAILURE_DID_NOT_FAIL"
    EXPECTED_FAIL_FAIL_COUNT=$((EXPECTED_FAIL_FAIL_COUNT+1))
    terminal_status "FAIL" "expected failure did not fail: $name"
  fi
}

run_ok_reject_output_pattern() {
  if ! should_run_current_section; then
    return
  fi
  local name="$1"
  local pattern="$2"
  shift 2
  local tmp_out="$TMP_ROOT/assert-${ASSERT_PASS_COUNT}-${ASSERT_FAIL_COUNT}.out"
  log_section "RUN ASSERT: $name"
  if [[ "$VERBOSE" -eq 1 ]]; then
    render_command "$@" | tee -a "$OUT"
  else
    render_command "$@" >>"$OUT"
  fi
  "$@" >"$tmp_out" 2>&1
  local rc=$?
  cat "$tmp_out" >>"$OUT"
  log ""
  log "exit_code=$rc"
  if [[ $rc -ne 0 ]]; then
    log "RESULT=FAIL_ASSERT_COMMAND_FAILED"
    ASSERT_FAIL_COUNT=$((ASSERT_FAIL_COUNT+1))
    terminal_status "FAIL" "$name"
    return
  fi
  if grep -Eq "$pattern" "$tmp_out"; then
    log "assert_pattern=$pattern"
    log "RESULT=FAIL_ASSERT_PATTERN_FOUND"
    ASSERT_FAIL_COUNT=$((ASSERT_FAIL_COUNT+1))
    terminal_status "FAIL" "$name"
  else
    log "assert_pattern=$pattern"
    log "RESULT=PASS_ASSERT_PATTERN_NOT_FOUND"
    ASSERT_PASS_COUNT=$((ASSERT_PASS_COUNT+1))
    terminal_status "PASS" "$name"
  fi
}

run_ok_require_output_pattern() {
  if ! should_run_current_section; then
    return
  fi
  local name="$1"
  local pattern="$2"
  shift 2
  local tmp_out="$TMP_ROOT/assert-${ASSERT_PASS_COUNT}-${ASSERT_FAIL_COUNT}.out"
  log_section "RUN ASSERT: $name"
  if [[ "$VERBOSE" -eq 1 ]]; then
    render_command "$@" | tee -a "$OUT"
  else
    render_command "$@" >>"$OUT"
  fi
  "$@" >"$tmp_out" 2>&1
  local rc=$?
  cat "$tmp_out" >>"$OUT"
  log ""
  log "exit_code=$rc"
  if [[ $rc -ne 0 ]]; then
    log "RESULT=FAIL_ASSERT_COMMAND_FAILED"
    ASSERT_FAIL_COUNT=$((ASSERT_FAIL_COUNT+1))
    terminal_status "FAIL" "$name"
    return
  fi
  if grep -Eq "$pattern" "$tmp_out"; then
    log "assert_pattern=$pattern"
    log "RESULT=PASS_ASSERT_PATTERN_FOUND"
    ASSERT_PASS_COUNT=$((ASSERT_PASS_COUNT+1))
    terminal_status "PASS" "$name"
  else
    log "assert_pattern=$pattern"
    log "RESULT=FAIL_ASSERT_PATTERN_NOT_FOUND"
    ASSERT_FAIL_COUNT=$((ASSERT_FAIL_COUNT+1))
    terminal_status "FAIL" "$name"
  fi
}

CLI=(pnpm --filter @security-workbench/cli start)

: >"$OUT"
log "Security Workbench full smoke test"
log "timestamp=$TIMESTAMP"
log "repo_root=$REPO_ROOT"
log "tmp_root=$TMP_ROOT"
log "output_file=$OUT"
if [[ "${#SELECTED_SECTIONS[@]}" -eq 0 ]]; then
  log "selected_sections=all"
else
  log "selected_sections=${SELECTED_SECTIONS[*]}"
fi
log "node_version=$(node --version 2>/dev/null || echo 'node not found')"
log "pnpm_version=$(pnpm --version 2>/dev/null || echo 'pnpm not found')"
terminal_header

smoke_section "core"

run_ok_require_output_pattern "cli help shows discovery usage" 'security-workbench list' "${CLI[@]}" help
run_ok_require_output_pattern "cli list shows registered workflows" 'browser_extension_review' "${CLI[@]}" list

cat >"$TMP_ROOT/iocs.txt" <<'DATA'
 https://evil.example.com/path

https://evil.example.com/path
admin@example.com
admin@example.com
hxxps://already[.]defanged[.]example
admin[@]already[.]defanged
192.168.1.10
2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
DATA

cat >"$TMP_ROOT/sample.json" <<'DATA'
{"url":"https://evil.example.com","email":"admin@example.com","enabled":true,"roles":["security","builder"]}
DATA

cat >"$TMP_ROOT/package-json.txt" <<'DATA'
{"name":"example","version":"1.0.0","scripts":{"build":"tsc"},"dependencies":{"left-pad":"1.3.0"}}
DATA
cat >"$TMP_ROOT/sample.csv" <<'DATA'
name,email,note
Alice,alice@example.com,"hello, world"
Bob,bob@example.com,"said ""hi"""
DATA
cat >"$TMP_ROOT/sample.yaml" <<'DATA'
name: example
enabled: true
roles:
  - security
  - builder
nested:
  count: 2
DATA

cat >"$TMP_ROOT/headers.txt" <<'DATA'
From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Test message
Received: from mail.example.com by mx.example.net
Received: from laptop.local by mail.example.com
X-Custom: one
 folded value
DATA

cat >"$TMP_ROOT/quoted-printable.txt" <<'DATA'
Subject:=20Hello=20World=21
Body:=20caf=C3=A9
DATA

cat >"$TMP_ROOT/lines.txt" <<'DATA'
  beta

alpha
beta
  alpha

Gamma
DATA

cat >"$TMP_ROOT/base64.txt" <<'DATA'
SGVsbG8gU2VjdXJpdHkgV29ya2JlbmNo
DATA

cat >"$TMP_ROOT/exposure-audit.mjs" <<'DATA'
import { pathToFileURL } from "node:url";

const root = process.cwd();
const packages = await import(pathToFileURL(`${root}/plugins/plugin-packages/dist/index.js`).href);
const schemas = await import(pathToFileURL(`${root}/packages/schemas/dist/index.js`).href);

const skill = packages.skills.find((candidate) => candidate.metadata.name === "parse_package_json");
if (!skill) {
  throw new Error("parse_package_json skill not found in plugin-packages export");
}

const exposure = skill.metadata.exposure;
if (!exposure) {
  throw new Error("parse_package_json missing exposure metadata");
}

const requiredSurfaces = ["cli", "api", "web", "mcp"];
for (const surface of requiredSurfaces) {
  if (!exposure.surfaces.includes(surface)) {
    throw new Error(`parse_package_json exposure missing surface: ${surface}`);
  }
}

const checks = [
  ["default_exposure", exposure.default_exposure, "enabled"],
  ["hosted_default", exposure.hosted_default, "allowlist_only"],
  ["requires_authentication", exposure.requires_authentication, true],
  ["rate_limit_recommended", exposure.rate_limit_recommended, true],
  ["audit_required", exposure.audit_required, true],
  ["max_input_mb", exposure.max_input_mb, 1],
  ["risk", exposure.risk, "low"],
];

for (const [name, actual, expected] of checks) {
  if (actual !== expected) {
    throw new Error(`parse_package_json exposure ${name} expected ${expected}, received ${actual}`);
  }
}

const localCli = schemas.exposureForProfile(exposure, "cli", "local");
if (localCli.exposure !== "enabled") {
  throw new Error(`local CLI exposure expected enabled, received ${JSON.stringify(localCli)}`);
}

const hostedMcp = schemas.exposureForProfile(exposure, "mcp", "hosted");
if (hostedMcp.exposure !== "allowlist_only") {
  throw new Error(`hosted MCP exposure expected allowlist_only, received ${JSON.stringify(hostedMcp)}`);
}

console.log("parse_package_json exposure metadata OK");
DATA

# nosemgrep: semgrep-rules.generic.secrets.security.detected-jwt-token, semgrep-rules.generic.secrets.gitleaks.jwt, generic.secrets.security.detected-jwt-token.detected-jwt-token -- synthetic unsigned JWT smoke fixture, not a secret
JWT_NONE="eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMiLCJyb2xlIjoiYWRtaW4ifQ."

run_ok "pnpm build" pnpm build
run_ok "parse_package_json exposure metadata audit" node "$TMP_ROOT/exposure-audit.mjs"
run_ok "pnpm test" pnpm test
run_ok "pnpm typecheck:test" pnpm typecheck:test

run_ok "skills list" "${CLI[@]}" skills list
run_ok "skills list --format table" "${CLI[@]}" skills list --format table
run_ok_require_output_pattern "skills list table uses Summary column" "Summary" "${CLI[@]}" skills list --format table
run_ok "skills list --format json" "${CLI[@]}" skills list --format json
run_ok "skills list --format tsv" "${CLI[@]}" skills list --format tsv
run_ok "skills list --category parser --format table" "${CLI[@]}" skills list --category parser --format table
run_ok "skills list --category parser --format json" "${CLI[@]}" skills list --category parser --format json

run_ok_require_output_pattern "parser list includes parse_http_headers" '^parse_http_headers[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_dockerfile" '^parse_dockerfile[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_github_actions_workflow" '^parse_github_actions_workflow[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_trufflehog_ndjson" '^parse_trufflehog_ndjson[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_sarif" '^parse_sarif[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_semgrep_json" '^parse_semgrep_json[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_checkov_json" '^parse_checkov_json[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_grype_json" '^parse_grype_json[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_pem_certificate" '^parse_pem_certificate[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_lockfiles" '^parse_lockfiles[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_sbom" '^parse_sbom[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_package_json" '^parse_package_json[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_csv" '^parse_csv[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes parse_yaml" '^parse_yaml[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes identify_hash" '^identify_hash[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes json_parse" '^json_parse[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes extract_iocs" '^extract_iocs[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes extract_defanged_urls" '^extract_defanged_urls[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes extract_hashes" '^extract_hashes[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes extract_cves" '^extract_cves[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_require_output_pattern "parser list includes extract_uuids" '^extract_uuids[[:space:]]' "${CLI[@]}" skills list --category parser --format tsv
run_ok_reject_output_pattern "transform list excludes parser-observation skills" '^(identify_hash|json_parse|extract_iocs|extract_urls|extract_defanged_urls|extract_domains|extract_emails|extract_ipv4|extract_hashes|extract_cves|extract_uuids)[[:space:]]' "${CLI[@]}" skills list --category transform --format tsv
run_ok "skills list --category transform --format table" "${CLI[@]}" skills list --category transform --format table
run_ok "skills list --category transform --format tsv" "${CLI[@]}" skills list --category transform --format tsv
run_ok_require_output_pattern "transform list includes normalize_scanner_results" '^normalize_scanner_results[[:space:]]' "${CLI[@]}" skills list --category transform --format tsv
run_ok_require_output_pattern "transform list includes dedupe_scanner_results" '^dedupe_scanner_results[[:space:]]' "${CLI[@]}" skills list --category transform --format tsv
run_ok_require_output_pattern "transform list includes scanner_summary" '^scanner_summary[[:space:]]' "${CLI[@]}" skills list --category transform --format tsv
run_ok_require_output_pattern "transform list includes merge_scanner_results" '^merge_scanner_results[[:space:]]' "${CLI[@]}" skills list --category transform --format tsv
run_ok_require_output_pattern "transform list includes normalize_indicators" '^normalize_indicators[[:space:]]' "${CLI[@]}" skills list --category transform --format tsv

run_ok "plugins list" "${CLI[@]}" plugins list
run_ok "plugins list --format table" "${CLI[@]}" plugins list --format table
run_ok_require_output_pattern "plugins list table uses Status column" "Status" "${CLI[@]}" plugins list --format table
run_ok_require_output_pattern "plugins list table uses Source column" "Source" "${CLI[@]}" plugins list --format table
run_ok_require_output_pattern "plugins list table uses Quality column" "Quality" "${CLI[@]}" plugins list --format table
run_ok "plugins list --format json" "${CLI[@]}" plugins list --format json
run_ok "plugins list --format tsv" "${CLI[@]}" plugins list --format tsv
run_ok "list plugins alias" "${CLI[@]}" list plugins
run_ok_require_output_pattern "list plugins alias forwards profile" "core-reviewers.*disabled.*minimal.*no" "${CLI[@]}" list plugins --profile minimal --format table
run_ok_require_output_pattern "plugins list includes core-utilities" '^core-utilities[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins list includes plugin-browser-extension" '^plugin-browser-extension[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins list includes plugin-scanner-normalize" '^plugin-scanner-normalize[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins list includes plugin-network-registries" '^plugin-network-registries[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins list includes plugin-packages" '^plugin-packages[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins list includes plugin-sbom" '^plugin-sbom[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins list includes plugin-url-triage" '^plugin-url-triage[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins list includes plugin-email" '^plugin-email[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins list includes plugin-certificates" '^plugin-certificates[[:space:]]' "${CLI[@]}" plugins list --format tsv
run_ok_require_output_pattern "plugins minimal profile enables core-utilities" "core-utilities.*enabled.*minimal.*yes" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins minimal profile disables reviewers" "core-reviewers.*disabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins minimal profile disables browser extension" "plugin-browser-extension.*disabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins minimal profile disables scanner normalize" "plugin-scanner-normalize.*disabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins minimal profile disables URL triage" "plugin-url-triage.*disabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins minimal profile disables email" "plugin-email.*disabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins minimal profile disables certificates" "plugin-certificates.*disabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins minimal profile disables packages" "plugin-packages.*disabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins minimal profile disables SBOM" "plugin-sbom.*disabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --format table
run_ok_require_output_pattern "plugins explicit enable overrides profile" "core-reviewers.*enabled.*minimal.*no" "${CLI[@]}" plugins list --profile minimal --enable-plugin core-reviewers --format table
run_ok_require_output_pattern "plugins explicit disable wins" "Status: disabled" "${CLI[@]}" plugins describe core-reviewers --enable-plugin core-reviewers --disable-plugin core-reviewers --format table
run_ok_require_output_pattern "plugins explicit disable reason visible" "Selection reason: explicit_disable" "${CLI[@]}" plugins describe core-reviewers --enable-plugin core-reviewers --disable-plugin core-reviewers --format table
run_ok "plugins describe core-utilities" "${CLI[@]}" plugins describe core-utilities
run_ok "plugins describe core-utilities --format table" "${CLI[@]}" plugins describe core-utilities --format table
run_ok_require_output_pattern "plugins describe includes Permissions" "Permissions" "${CLI[@]}" plugins describe core-utilities --format table
run_ok_require_output_pattern "plugins describe includes quality label" "Quality: beta" "${CLI[@]}" plugins describe core-utilities --format table
run_ok_require_output_pattern "plugins describe includes selected profile" "Profile: minimal" "${CLI[@]}" plugins describe core-utilities --profile minimal --format table
run_ok "plugins describe core-utilities --format json" "${CLI[@]}" plugins describe core-utilities --format json
run_ok "plugins describe core-utilities --format tsv" "${CLI[@]}" plugins describe core-utilities --format tsv

run_ok_require_output_pattern "minimal skills include parser capability" "^parse_jwt[[:space:]]" "${CLI[@]}" skills list --profile minimal --format tsv
run_ok_reject_output_pattern "minimal skills exclude reviewer capability" "^review_jwt[[:space:]]" "${CLI[@]}" skills list --profile minimal --format tsv
run_ok_require_output_pattern "explicit plugin enable adds reviewer skill" "^review_jwt[[:space:]]" "${CLI[@]}" skills list --profile minimal --enable-plugin core-reviewers --format tsv
run_ok_reject_output_pattern "explicit plugin disable removes utility skill" "^base64_encode[[:space:]]" "${CLI[@]}" skills list --disable-plugin core-utilities --format tsv
run_ok_require_output_pattern "explicit URL triage enable adds parse_url" '^parse_url[[:space:]]' "${CLI[@]}" skills list --profile minimal --enable-plugin plugin-url-triage --format tsv
run_ok_reject_output_pattern "explicit URL triage disable removes parse_url" '^parse_url[[:space:]]' "${CLI[@]}" skills list --disable-plugin plugin-url-triage --format tsv
run_ok_require_output_pattern "explicit email enable adds parse_email_headers" '^parse_email_headers[[:space:]]' "${CLI[@]}" skills list --profile minimal --enable-plugin plugin-email --format tsv
run_ok_reject_output_pattern "explicit email disable removes parse_email_headers" '^parse_email_headers[[:space:]]' "${CLI[@]}" skills list --disable-plugin plugin-email --format tsv
run_ok_require_output_pattern "explicit certificates enable adds parse_pem_certificate" '^parse_pem_certificate[[:space:]]' "${CLI[@]}" skills list --profile minimal --enable-plugin plugin-certificates --format tsv
run_ok_reject_output_pattern "explicit certificates disable removes parse_pem_certificate" '^parse_pem_certificate[[:space:]]' "${CLI[@]}" skills list --disable-plugin plugin-certificates --format tsv
run_ok_require_output_pattern "explicit packages enable adds parse_package_json" '^parse_package_json[[:space:]]' "${CLI[@]}" skills list --profile minimal --enable-plugin plugin-packages --format tsv
run_ok_reject_output_pattern "explicit packages disable removes parse_package_json" '^parse_package_json[[:space:]]' "${CLI[@]}" skills list --disable-plugin plugin-packages --format tsv
run_ok_require_output_pattern "explicit SBOM enable adds parse_sbom" '^parse_sbom[[:space:]]' "${CLI[@]}" skills list --profile minimal --enable-plugin plugin-sbom --format tsv
run_ok_reject_output_pattern "explicit SBOM disable removes parse_sbom" '^parse_sbom[[:space:]]' "${CLI[@]}" skills list --disable-plugin plugin-sbom --format tsv

smoke_section "workflows"

run_ok "workflows list" "${CLI[@]}" workflows list
run_ok "workflows list --format table" "${CLI[@]}" workflows list --format table
run_ok_require_output_pattern "workflows list table uses Summary column" "Summary" "${CLI[@]}" workflows list --format table
run_ok "workflows list --format json" "${CLI[@]}" workflows list --format json
run_ok_require_output_pattern "workflows list includes browser_extension_review" "^browser_extension_review[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok_require_output_pattern "workflows list includes static_analysis_triage" "^static_analysis_triage[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok_require_output_pattern "workflows list includes certificate_review" "^certificate_review[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok_require_output_pattern "workflows list includes jwt_review" "^jwt_review[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok_require_output_pattern "workflows list includes sbom_review" "^sbom_review[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok_require_output_pattern "workflows list includes package_manifest_review" "^package_manifest_review[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok_require_output_pattern "workflows list includes lockfile_review" "^lockfile_review[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok_reject_output_pattern "minimal profile omits reviewer workflow" "^jwt_review[[:space:]]" "${CLI[@]}" workflows list --profile minimal --format tsv
run_ok_reject_output_pattern "minimal profile omits browser extension workflow" "^browser_extension_review[[:space:]]" "${CLI[@]}" workflows list --profile minimal --format tsv
run_ok_require_output_pattern "explicit scanner normalize enable restores owned workflow" "^static_analysis_triage[[:space:]]" "${CLI[@]}" workflows list --profile minimal --enable-plugin plugin-scanner-normalize --format tsv
run_ok_reject_output_pattern "explicit scanner normalize disable removes owned workflow" "^static_analysis_triage[[:space:]]" "${CLI[@]}" workflows list --disable-plugin plugin-scanner-normalize --format tsv
run_ok_require_output_pattern "explicit browser extension enable restores owned workflow" "^browser_extension_review[[:space:]]" "${CLI[@]}" workflows list --profile minimal --enable-plugin plugin-browser-extension --format tsv
run_ok_reject_output_pattern "explicit browser extension disable removes owned workflow" "^browser_extension_review[[:space:]]" "${CLI[@]}" workflows list --disable-plugin plugin-browser-extension --format tsv
run_ok_require_output_pattern "explicit certificates enable restores owned workflow" "^certificate_review[[:space:]]" "${CLI[@]}" workflows list --profile minimal --enable-plugin plugin-certificates --format tsv
run_ok_reject_output_pattern "explicit certificates disable removes owned workflow" "^certificate_review[[:space:]]" "${CLI[@]}" workflows list --disable-plugin plugin-certificates --format tsv
run_ok_require_output_pattern "explicit packages enable restores package manifest workflow" "^package_manifest_review[[:space:]]" "${CLI[@]}" workflows list --profile minimal --enable-plugin plugin-packages --format tsv
run_ok_require_output_pattern "explicit packages enable restores lockfile workflow" "^lockfile_review[[:space:]]" "${CLI[@]}" workflows list --profile minimal --enable-plugin plugin-packages --format tsv
run_ok_reject_output_pattern "explicit packages disable removes package manifest workflow" "^package_manifest_review[[:space:]]" "${CLI[@]}" workflows list --disable-plugin plugin-packages --format tsv
run_ok_reject_output_pattern "explicit packages disable removes lockfile workflow" "^lockfile_review[[:space:]]" "${CLI[@]}" workflows list --disable-plugin plugin-packages --format tsv
run_ok_require_output_pattern "explicit SBOM enable restores owned workflow" "^sbom_review[[:space:]]" "${CLI[@]}" workflows list --profile minimal --enable-plugin plugin-sbom --format tsv
run_ok_reject_output_pattern "explicit SBOM disable removes owned workflow" "^sbom_review[[:space:]]" "${CLI[@]}" workflows list --disable-plugin plugin-sbom --format tsv
run_ok_require_output_pattern "explicit reviewer enable restores jwt workflow" "^jwt_review[[:space:]]" "${CLI[@]}" workflows list --profile minimal --enable-plugin core-reviewers --format tsv
run_ok_reject_output_pattern "explicit reviewer disable removes jwt workflow" "^jwt_review[[:space:]]" "${CLI[@]}" workflows list --disable-plugin core-reviewers --format tsv
run_ok "persistently disable scanner normalize" "${CLI[@]}" plugins disable plugin-scanner-normalize
run_ok_require_output_pattern "persisted scanner disable is visible" "plugin-scanner-normalize.*disabled.*local-config.*disabled" "${CLI[@]}" plugins list --format table
run_ok_require_output_pattern "persisted scanner disable describe source is visible" "Status source: local-config" "${CLI[@]}" plugins describe plugin-scanner-normalize --format table
run_ok_reject_output_pattern "persisted scanner disable removes owned workflow" "^static_analysis_triage[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok_require_output_pattern "invocation enable overrides persisted scanner disable" "^static_analysis_triage[[:space:]]" "${CLI[@]}" workflows list --enable-plugin plugin-scanner-normalize --format tsv
run_ok "persistently enable scanner normalize" "${CLI[@]}" plugins enable plugin-scanner-normalize
run_ok_require_output_pattern "persisted scanner enable is visible" "plugin-scanner-normalize.*enabled.*local-config.*enabled" "${CLI[@]}" plugins list --format table
run_ok "reset persisted scanner override" "${CLI[@]}" plugins reset plugin-scanner-normalize
run_ok_require_output_pattern "reset scanner follows default profile" "plugin-scanner-normalize.*enabled.*profile:default.*profile" "${CLI[@]}" plugins list --format table
run_ok_require_output_pattern "reset scanner restores owned workflow" "^static_analysis_triage[[:space:]]" "${CLI[@]}" workflows list --format tsv
run_ok "persistently disable scanner before reset all" "${CLI[@]}" plugins disable plugin-scanner-normalize
run_ok "reset all persisted plugin overrides" "${CLI[@]}" plugins reset --all
run_ok_require_output_pattern "reset all scanner follows default profile" "plugin-scanner-normalize.*enabled.*profile:default.*profile" "${CLI[@]}" plugins list --format table
run_ok "reset all removes plugin config file" test ! -e "$XDG_CONFIG_HOME/security-workbench/config.json"
run_ok "reset all is idempotent" "${CLI[@]}" plugins reset --all
run_ok "workflows describe jwt_review" "${CLI[@]}" workflows describe jwt_review
run_ok "workflows describe jwt_review --format table" "${CLI[@]}" workflows describe jwt_review --format table
run_ok "workflows describe jwt_review --format json" "${CLI[@]}" workflows describe jwt_review --format json
run_ok "workflows describe browser_extension_review --format table" "${CLI[@]}" workflows describe browser_extension_review --format table
run_ok_require_output_pattern "workflow describe jwt_review includes Limits" "Limits" "${CLI[@]}" workflows describe jwt_review --format table
run_ok "workflow browser_extension_review fixture" "${CLI[@]}" workflows run browser_extension_review --input-file "$FIXTURES_ROOT/browser-extension/manifest-v2-broad-hosts.json" --format pretty
run_ok_require_output_pattern "workflow browser_extension_review output includes finding" "Browser Extension Finding" "${CLI[@]}" workflows run browser_extension_review --input-file "$FIXTURES_ROOT/browser-extension/manifest-v2-broad-hosts.json" --format pretty
run_ok "workflow static_analysis_triage fixture" "${CLI[@]}" workflows run static_analysis_triage --input-file "$FIXTURES_ROOT/sarif/codeql-results.sarif" --format pretty
run_ok_require_output_pattern "workflow static_analysis_triage output includes summary" "Static-analysis triage summary" "${CLI[@]}" workflows run static_analysis_triage --input-file "$FIXTURES_ROOT/sarif/codeql-results.sarif" --format pretty
run_ok_require_output_pattern "workflow static_analysis_triage json includes step count" '"step_count": 4' "${CLI[@]}" workflows run static_analysis_triage --input-file "$FIXTURES_ROOT/sarif/codeql-results.sarif" --format json
run_ok "workflow certificate_review fixture" "${CLI[@]}" workflows run certificate_review --input-file "$FIXTURES_ROOT/certificates/example-cert.pem" --format pretty
run_ok_require_output_pattern "workflow certificate_review output includes certificate signal" 'certificate\.ca_certificate_present' "${CLI[@]}" workflows run certificate_review --input-file "$FIXTURES_ROOT/certificates/example-cert.pem" --format pretty
run_ok "workflow jwt_review fixture" "${CLI[@]}" workflows run jwt_review --input-file "$FIXTURES_ROOT/jwt/alg-none.jwt" --format pretty
run_ok_require_output_pattern "workflow jwt_review output includes alg none signal" 'jwt\.unsecured_algorithm_observed' "${CLI[@]}" workflows run jwt_review --input-file "$FIXTURES_ROOT/jwt/alg-none.jwt" --format pretty
run_ok "workflow sbom_review fixture" "${CLI[@]}" workflows run sbom_review --input-file "$FIXTURES_ROOT/sbom/cyclonedx.json" --format pretty
run_ok_require_output_pattern "workflow sbom_review output includes missing version signal" 'sbom\.component_version_not_observed' "${CLI[@]}" workflows run sbom_review --input-file "$FIXTURES_ROOT/sbom/cyclonedx.json" --format pretty
run_ok "workflow package_manifest_review fixture" "${CLI[@]}" workflows run package_manifest_review --input-file "$FIXTURES_ROOT/package-json/basic-package.json" --format pretty
run_ok_require_output_pattern "workflow package_manifest_review output includes package manager signal" 'package\.package_manager_not_observed' "${CLI[@]}" workflows run package_manifest_review --input-file "$FIXTURES_ROOT/package-json/basic-package.json" --format pretty
run_ok "workflow lockfile_review fixture" "${CLI[@]}" workflows run lockfile_review --input-file "$FIXTURES_ROOT/lockfiles/package-lock.json" --format pretty
run_ok_require_output_pattern "workflow lockfile_review output includes dependency graph signal" 'package\.lockfile_dependency_graph_observed' "${CLI[@]}" workflows run lockfile_review --input-file "$FIXTURES_ROOT/lockfiles/package-lock.json" --format pretty
run_ok_require_output_pattern "workflow jwt_review json includes step count" '"step_count": 2' "${CLI[@]}" workflows run jwt_review --input-file "$FIXTURES_ROOT/jwt/alg-none.jwt" --format json
run_ok_require_output_pattern "workflow package_manifest_review json includes step count" '"step_count": 2' "${CLI[@]}" workflows run package_manifest_review --input-file "$FIXTURES_ROOT/package-json/basic-package.json" --format json
run_ok_require_output_pattern "workflow lockfile_review json includes step count" '"step_count": 2' "${CLI[@]}" workflows run lockfile_review --input-file "$FIXTURES_ROOT/lockfiles/package-lock.json" --format json

run_ok "skills describe parse_jwt" "${CLI[@]}" skills describe parse_jwt
run_ok "skills describe parse_jwt --format table" "${CLI[@]}" skills describe parse_jwt --format table
run_ok_require_output_pattern "skills describe parse_jwt includes detail card sections" "Use when" "${CLI[@]}" skills describe parse_jwt --format table
run_ok "skills describe parse_jwt --format json" "${CLI[@]}" skills describe parse_jwt --format json
run_ok "skills describe parse_jwt --format tsv" "${CLI[@]}" skills describe parse_jwt --format tsv
smoke_section "plugin:core-parsers"

run_ok "skills describe parse_http_headers --format table" "${CLI[@]}" skills describe parse_http_headers --format table
run_ok "skills describe review_security_headers --format table" "${CLI[@]}" skills describe review_security_headers --format table
run_ok "skills describe parse_dockerfile --format table" "${CLI[@]}" skills describe parse_dockerfile --format table
run_ok "skills describe parse_github_actions_workflow --format table" "${CLI[@]}" skills describe parse_github_actions_workflow --format table
smoke_section "plugin:scanner-normalize"

run_ok "skills describe parse_trufflehog_ndjson --format table" "${CLI[@]}" skills describe parse_trufflehog_ndjson --format table
run_ok "skills describe parse_sarif --format table" "${CLI[@]}" skills describe parse_sarif --format table
run_ok "skills describe parse_semgrep_json --format table" "${CLI[@]}" skills describe parse_semgrep_json --format table
run_ok "skills describe parse_checkov_json --format table" "${CLI[@]}" skills describe parse_checkov_json --format table
run_ok "skills describe parse_grype_json --format table" "${CLI[@]}" skills describe parse_grype_json --format table
smoke_section "plugin:packages"

run_ok "skills describe parse_lockfiles --format table" "${CLI[@]}" skills describe parse_lockfiles --format table

smoke_section "plugin:sbom"

run_ok "skills describe parse_sbom --format table" "${CLI[@]}" skills describe parse_sbom --format table
smoke_section "plugin:scanner-normalize"

run_ok "skills describe normalize_scanner_results --format table" "${CLI[@]}" skills describe normalize_scanner_results --format table
run_ok "skills describe dedupe_scanner_results --format table" "${CLI[@]}" skills describe dedupe_scanner_results --format table
run_ok "skills describe scanner_summary --format table" "${CLI[@]}" skills describe scanner_summary --format table
run_ok "skills describe merge_scanner_results --format table" "${CLI[@]}" skills describe merge_scanner_results --format table
run_ok "skills describe review_static_analysis_results --format table" "${CLI[@]}" skills describe review_static_analysis_results --format table

smoke_section "plugin:scanner-normalize"

run_ok "skills describe score_static_analysis_attention --format table" "${CLI[@]}" skills describe score_static_analysis_attention --format table

smoke_section "plugin:scanner-normalize"

run_ok "skills describe generate_static_analysis_triage_summary --format table" "${CLI[@]}" skills describe generate_static_analysis_triage_summary --format table

smoke_section "plugin:packages"

run_ok "skills describe parse_package_json --format table" "${CLI[@]}" skills describe parse_package_json --format table

smoke_section "plugin:core-parsers"

run_ok "skills describe parse_csv --format table" "${CLI[@]}" skills describe parse_csv --format table
run_ok "skills describe parse_yaml --format table" "${CLI[@]}" skills describe parse_yaml --format table
run_ok "skills describe base64_decode --format table" "${CLI[@]}" skills describe base64_decode --format table
run_ok "skills describe extract_hashes --format tsv" "${CLI[@]}" skills describe extract_hashes --format tsv

smoke_section "plugin:core-utilities"

run_ok "base64_encode" "${CLI[@]}" skills run base64_encode --input "Hello Security Workbench"
run_ok "base64_encode --format json" "${CLI[@]}" skills run base64_encode --input "Hello Security Workbench" --format json
run_ok "base64_encode --format pretty" "${CLI[@]}" skills run base64_encode --input "Hello Security Workbench" --format pretty
run_ok "base64_decode" "${CLI[@]}" skills run base64_decode --input "SGVsbG8gU2VjdXJpdHkgV29ya2JlbmNo"
run_ok "base64_decode from file" "${CLI[@]}" skills run base64_decode --input-file "$TMP_ROOT/base64.txt"
run_ok "base32_encode" "${CLI[@]}" skills run base32_encode --input "hello"
run_ok "base32_decode" "${CLI[@]}" skills run base32_decode --input "NBSWY3DP"
run_ok "hex_encode" "${CLI[@]}" skills run hex_encode --input "Hello"
run_ok "hex_decode" "${CLI[@]}" skills run hex_decode --input "48656c6c6f"
run_ok "url_encode" "${CLI[@]}" skills run url_encode --input "hello world?x=1&y=2"
run_ok "url_decode" "${CLI[@]}" skills run url_decode --input "hello%20world%3Fx%3D1%26y%3D2"
run_ok "rot13" "${CLI[@]}" skills run rot13 --input "uryyb jbeyq"
run_ok "identify_hash" "${CLI[@]}" skills run identify_hash --input "hello"
run_ok "md5_hash" pnpm --filter @security-workbench/cli start skills run md5_hash --input hello
run_ok "sha1_hash" pnpm --filter @security-workbench/cli start skills run sha1_hash --input hello
run_ok "sha256_hash" pnpm --filter @security-workbench/cli start skills run sha256_hash --input hello

run_ok "describe identify_hash" pnpm --filter @security-workbench/cli start skills describe identify_hash --format table
run_ok "identify_hash md5" pnpm --filter @security-workbench/cli start skills run identify_hash --input 5d41402abc4b2a76b9719d911017c592 --format pretty
run_ok "md5_hash" pnpm --filter @security-workbench/cli start skills run md5_hash --input hello --format pretty
run_ok "sha1_hash" pnpm --filter @security-workbench/cli start skills run sha1_hash --input hello --format pretty
run_ok "sha512_hash" pnpm --filter @security-workbench/cli start skills run sha512_hash --input hello --format pretty
run_ok "sha512_hash" pnpm --filter @security-workbench/cli start skills run sha512_hash --input hello
run_ok "json_parse inline" "${CLI[@]}" skills run json_parse --input '{"ioc":"hxxps://evil[.]example[.]com","severity":"test"}'
run_ok "json_format inline" "${CLI[@]}" skills run json_format --input '{"user":"brandon","roles":["security","builder"],"enabled":true}'
run_ok "json_format from file" "${CLI[@]}" skills run json_format --input-file "$TMP_ROOT/sample.json"
run_ok "parse_package_json from file" "${CLI[@]}" skills run parse_package_json --input-file "$TMP_ROOT/package-json.txt"
run_ok "parse_package_json --format pretty" "${CLI[@]}" skills run parse_package_json --input-file "$TMP_ROOT/package-json.txt" --format pretty
run_ok "parse_csv from file" "${CLI[@]}" skills run parse_csv --input-file "$TMP_ROOT/sample.csv"
run_ok "parse_csv --format pretty" "${CLI[@]}" skills run parse_csv --input-file "$TMP_ROOT/sample.csv" --format pretty
run_ok "parse_yaml from file" "${CLI[@]}" skills run parse_yaml --input-file "$TMP_ROOT/sample.yaml"
run_ok "parse_yaml --format pretty" "${CLI[@]}" skills run parse_yaml --input-file "$TMP_ROOT/sample.yaml" --format pretty
run_ok "parse_jwt alg none" "${CLI[@]}" skills run parse_jwt --input "$JWT_NONE"
run_ok "html_entity_decode" "${CLI[@]}" skills run html_entity_decode --input 'Alert: &lt;script&gt;test&lt;/script&gt; &amp; &#x41;'
run_ok "unicode_escape_decode" "${CLI[@]}" skills run unicode_escape_decode --input 'line1\nline2\t\u0041\u{1F600}'
run_ok "quoted_printable_decode inline" "${CLI[@]}" skills run quoted_printable_decode --input 'Subject:=20Hello=20World=21=0ABody:=20caf=C3=A9'
run_ok "quoted_printable_decode from file" "${CLI[@]}" skills run quoted_printable_decode --input-file "$TMP_ROOT/quoted-printable.txt"
run_ok "calculate_entropy low entropy" "${CLI[@]}" skills run calculate_entropy --input "aaaaaaaa"
run_ok "calculate_entropy mixed" "${CLI[@]}" skills run calculate_entropy --input "a8F!zQ91pL"
run_ok "string_normalize" "${CLI[@]}" skills run string_normalize --input "é"
run_ok "defang_iocs inline" "${CLI[@]}" skills run defang_iocs --input "https://evil.example.com/path admin@example.com"
run_ok "defang_iocs already-defanged inline" "${CLI[@]}" skills run defang_iocs --input "hxxps://already[.]defanged[.]example admin[@]example[.]com"
run_ok_reject_output_pattern "defang_iocs idempotency assertion" '\[\[\.\]\]|\[\[@\]\]' "${CLI[@]}" skills run defang_iocs --input "hxxps://already[.]defanged[.]example admin[@]example[.]com"
run_ok "defang_iocs from file" "${CLI[@]}" skills run defang_iocs --input-file "$TMP_ROOT/iocs.txt"
run_ok_reject_output_pattern "defang_iocs from file idempotency assertion" '\[\[\.\]\]|\[\[@\]\]' "${CLI[@]}" skills run defang_iocs --input-file "$TMP_ROOT/iocs.txt"
run_ok "refang_iocs inline" "${CLI[@]}" skills run refang_iocs --input "hxxps://evil[.]example[.]com/path admin[@]example[.]com"
run_ok "refang_iocs alternate forms" "${CLI[@]}" skills run refang_iocs --input "evil(dot)example[dot]com admin(at)example(.)com"
run_ok "extract_iocs from file" "${CLI[@]}" skills run extract_iocs --input-file "$TMP_ROOT/iocs.txt"
run_ok "normalize_indicators inline" "${CLI[@]}" skills run normalize_indicators --input "hxxps://evil[.]example/login admin<at>evil<dot>example"
run_ok_require_output_pattern "normalize_indicators output includes candidate limitation" 'does not confirm IOC status' "${CLI[@]}" skills run normalize_indicators --input "hxxps://evil[.]example/login admin<at>evil<dot>example" --format pretty
run_ok "extract_urls from file" "${CLI[@]}" skills run extract_urls --input-file "$TMP_ROOT/iocs.txt"
run_ok "extract_domains from file" "${CLI[@]}" skills run extract_domains --input-file "$TMP_ROOT/iocs.txt"
run_ok "extract_emails from file" "${CLI[@]}" skills run extract_emails --input-file "$TMP_ROOT/iocs.txt"
run_ok "extract_ipv4 from file" "${CLI[@]}" skills run extract_ipv4 --input-file "$TMP_ROOT/iocs.txt"
run_ok "extract_hashes from file" "${CLI[@]}" skills run extract_hashes --input-file "$TMP_ROOT/iocs.txt"
run_ok "extract_cves from fixture" "${CLI[@]}" skills run extract_cves --input-file "$FIXTURES_ROOT/identifiers/cves-and-uuids.txt"
run_ok "extract_uuids from fixture" "${CLI[@]}" skills run extract_uuids --input-file "$FIXTURES_ROOT/identifiers/cves-and-uuids.txt"
run_ok "trim_lines from file" "${CLI[@]}" skills run trim_lines --input-file "$TMP_ROOT/lines.txt"
run_ok "remove_empty_lines from file" "${CLI[@]}" skills run remove_empty_lines --input-file "$TMP_ROOT/lines.txt"
run_ok "dedupe_lines from file" "${CLI[@]}" skills run dedupe_lines --input-file "$TMP_ROOT/lines.txt"
run_ok "sort_lines from file" "${CLI[@]}" skills run sort_lines --input-file "$TMP_ROOT/lines.txt"
run_ok "count_lines from file" "${CLI[@]}" skills run count_lines --input-file "$TMP_ROOT/lines.txt"

smoke_section "plugin:url-triage"

run_ok "skills describe parse_url --format json" "${CLI[@]}" skills describe parse_url --format json
run_ok "skills describe review_url --format table" "${CLI[@]}" skills describe review_url --format table
run_ok_require_output_pattern "reviewer list includes review_url" '^review_url[[:space:]]' "${CLI[@]}" skills list --category reviewer --format tsv
run_ok "parse_url credential redaction" "${CLI[@]}" skills run parse_url --input "https://user:pass@example.com/path?x=1"
run_ok "extract_defanged_urls inline" "${CLI[@]}" skills run extract_defanged_urls --input "hxxps://evil[.]example/login hxxp://mirror<dot>example(.)net/file"
run_ok_require_output_pattern "extract_defanged_urls output includes normalized URL" 'https://evil\.example/login' "${CLI[@]}" skills run extract_defanged_urls --input "hxxps://evil[.]example/login" --format pretty --unsafe
run_expect_fail "parse_url rejects invalid URL" "${CLI[@]}" skills run parse_url --input "not a url"
run_expect_fail "review_url rejects raw url-like object" "${CLI[@]}" skills run review_url --input '{"url":"https://example.com"}'

smoke_section "core"

run_expect_fail "skills list rejects bad --format" "${CLI[@]}" skills list --format yaml
run_expect_fail "skills list rejects bad --category" "${CLI[@]}" skills list --category banana
run_expect_fail "skills run rejects unsupported --format" "${CLI[@]}" skills run base64_encode --input "Hello" --format table
run_expect_fail "skills run rejects list-only --category" "${CLI[@]}" skills run base64_encode --input "Hello" --category transform
run_expect_fail "skills describe requires skill name" "${CLI[@]}" skills describe
run_expect_fail "skills describe rejects bad --format" "${CLI[@]}" skills describe parse_jwt --format yaml
run_expect_fail "skills describe rejects --category" "${CLI[@]}" skills describe parse_jwt --category parser
run_expect_fail "skills describe rejects unknown skill" "${CLI[@]}" skills describe no_such_skill
run_expect_fail "workflows describe requires workflow name" "${CLI[@]}" workflows describe
run_expect_fail "workflows describe rejects bad --format" "${CLI[@]}" workflows describe jwt_review --format pretty
run_expect_fail "workflows describe rejects unknown workflow" "${CLI[@]}" workflows describe no_such_workflow
run_expect_fail "plugins list rejects bad --format" "${CLI[@]}" plugins list --format yaml
run_expect_fail "plugins describe requires plugin name" "${CLI[@]}" plugins describe
run_expect_fail "plugins describe rejects unknown plugin" "${CLI[@]}" plugins describe no_such_plugin
run_expect_fail "plugins enable rejects unknown plugin" "${CLI[@]}" plugins enable no_such_plugin
run_expect_fail "plugins disable rejects unknown plugin" "${CLI[@]}" plugins disable no_such_plugin
run_expect_fail "plugins reset rejects unknown unconfigured plugin" "${CLI[@]}" plugins reset no_such_plugin
run_expect_fail "plugins reset rejects malformed all flag" "${CLI[@]}" plugins reset --unknown
run_expect_fail "plugins list rejects unknown profile" "${CLI[@]}" plugins list --profile no_such_profile
run_expect_fail "plugins list rejects unknown enable override" "${CLI[@]}" plugins list --enable-plugin no_such_plugin
run_expect_fail "plugins list rejects duplicate enable override" "${CLI[@]}" plugins list --enable-plugin core-output --enable-plugin core-output
run_expect_fail "skills list rejects force-enable of non-runtime plugin" "${CLI[@]}" skills list --enable-plugin no_such_plugin
run_expect_fail "reject both --input and --input-file" "${CLI[@]}" skills run base64_encode --input "Hello" --input-file "$TMP_ROOT/base64.txt"
run_expect_fail "reject directory as --input-file" "${CLI[@]}" skills run base64_encode --input-file "$TMP_ROOT"
run_expect_fail "base32_decode rejects bad middle padding" "${CLI[@]}" skills run base32_decode --input "NBS=Y3DP"
run_expect_fail "base32_decode rejects invalid length" "${CLI[@]}" skills run base32_decode --input "NBSWY3D"
run_expect_fail "json_parse rejects invalid JSON" "${CLI[@]}" skills run json_parse --input '{bad json}'
smoke_section "plugin:core-parsers"

run_expect_fail "parse_http_headers rejects no valid headers" "${CLI[@]}" skills run parse_http_headers --input $'HTTP/1.1 200 OK\nnot a header'
run_expect_fail "parse_dockerfile rejects no valid instructions" "${CLI[@]}" skills run parse_dockerfile --input $'# comment only\n\n# syntax=docker/dockerfile:1'
run_expect_fail "parse_github_actions_workflow rejects missing jobs" "${CLI[@]}" skills run parse_github_actions_workflow --input $'name: No Jobs\non: push'
smoke_section "plugin:scanner-normalize"

run_expect_fail "parse_trufflehog_ndjson rejects no valid records" "${CLI[@]}" skills run parse_trufflehog_ndjson --input $'{bad json}\n[]'
run_expect_fail "parse_sarif rejects missing runs" "${CLI[@]}" skills run parse_sarif --input '{"version":"2.1.0"}'
run_expect_fail "parse_semgrep_json rejects missing results" "${CLI[@]}" skills run parse_semgrep_json --input '{"version":"1.0.0"}'
run_expect_fail "parse_checkov_json rejects missing results" "${CLI[@]}" skills run parse_checkov_json --input '{"check_type":"terraform"}'
run_expect_fail "parse_grype_json rejects missing matches" "${CLI[@]}" skills run parse_grype_json --input '{"descriptor":{"name":"grype"}}'
smoke_section "plugin:packages"

run_expect_fail "parse_lockfiles rejects unknown content" "${CLI[@]}" skills run parse_lockfiles --input 'not a lockfile'
run_expect_fail "parse_package_json rejects invalid JSON" "${CLI[@]}" skills run parse_package_json --input '{bad json}'
run_expect_fail "parse_package_json rejects arrays" "${CLI[@]}" skills run parse_package_json --input '[]'
run_expect_fail "parse_package_json rejects null" "${CLI[@]}" skills run parse_package_json --input 'null'

smoke_section "plugin:core-parsers"

run_expect_fail "parse_csv rejects malformed quoted field" "${CLI[@]}" skills run parse_csv --input $'name,note\nAlice,"unterminated'
run_expect_fail "parse_yaml rejects malformed YAML" "${CLI[@]}" skills run parse_yaml --input $'name: [unterminated'
smoke_section "plugin:network-registries"

run_expect_fail "parse_ip_prefix_list rejects no valid entries" "${CLI[@]}" skills run parse_ip_prefix_list --input-file "$FIXTURES_ROOT/ip-prefixes/no-valid-prefixes.txt"
run_expect_fail "parse_asn_list rejects no valid entries" "${CLI[@]}" skills run parse_asn_list --input-file "$FIXTURES_ROOT/asn/no-valid-asn-list.txt"
run_expect_fail "parse_asn_allow_deny_list rejects no valid entries" "${CLI[@]}" skills run parse_asn_allow_deny_list --input-file "$FIXTURES_ROOT/asn/no-valid-asn-allow-deny-list.txt"
run_expect_fail "parse_asn_observations rejects no valid entries" "${CLI[@]}" skills run parse_asn_observations --input-file "$FIXTURES_ROOT/asn/no-valid-asn-observations.txt"
run_expect_fail "parse_bgp_prefix_table rejects no valid entries" "${CLI[@]}" skills run parse_bgp_prefix_table --input-file "$FIXTURES_ROOT/asn/no-valid-bgp-prefix-table.txt"
run_expect_fail "parse_rir_delegated_stats rejects no valid entries" "${CLI[@]}" skills run parse_rir_delegated_stats --input-file "$FIXTURES_ROOT/asn/no-valid-rir-delegated-stats.txt"
run_expect_fail "parse_routeviews_prefix2as_snapshot rejects no valid entries" "${CLI[@]}" skills run parse_routeviews_prefix2as_snapshot --input-file "$FIXTURES_ROOT/asn/no-valid-routeviews-prefix2as-snapshot.txt"
run_expect_fail "normalize_network_registry_snapshot rejects no valid entries" "${CLI[@]}" skills run normalize_network_registry_snapshot --input-file "$FIXTURES_ROOT/asn/no-valid-network-registry-snapshot.json"
run_expect_fail "lookup_ip_prefix_membership_local rejects missing registry" "${CLI[@]}" skills run lookup_ip_prefix_membership_local --input '{"candidates":"192.0.2.1"}'
run_expect_fail "review_prefix_membership rejects raw object" "${CLI[@]}" skills run review_prefix_membership --input '{"artifact":{"type":"asn_membership_lookup"},"observed":{},"results":[]}'
run_expect_fail "review_asn_membership rejects raw object" "${CLI[@]}" skills run review_asn_membership --input '{"artifact":{"type":"ip_prefix_membership_lookup"},"observed":{},"results":[]}'
run_expect_fail "lookup_asn_membership_local rejects missing registry" "${CLI[@]}" skills run lookup_asn_membership_local --input '{"asns":"AS64500"}'
smoke_section "plugin:mac-oui"

run_expect_fail "parse_mac_address_lists rejects no valid entries" "${CLI[@]}" skills run parse_mac_address_lists --input-file "$FIXTURES_ROOT/mac-oui/no-valid-mac-address-list.txt"
run_expect_fail "parse_oui_registry_snapshots rejects no valid entries" "${CLI[@]}" skills run parse_oui_registry_snapshots --input-file "$FIXTURES_ROOT/mac-oui/no-valid-oui-registry-snapshot.txt"
run_expect_fail "normalize_oui_registry_snapshot rejects no valid entries" "${CLI[@]}" skills run normalize_oui_registry_snapshot --input-file "$FIXTURES_ROOT/mac-oui/no-valid-oui-registry-snapshot.txt"
run_expect_fail "lookup_mac_vendor_local rejects missing registry" "${CLI[@]}" skills run lookup_mac_vendor_local --input '{"mac_addresses":"00:11:22:33:44:55"}'


smoke_section "plugin:core-parsers"

# PR 5C.1 fixture-backed CLI examples
run_ok "fixture parse_http_headers security headers" "${CLI[@]}" skills run parse_http_headers --input-file "$FIXTURES_ROOT/http-headers/security-headers.txt" --format pretty
run_ok "fixture parse_dockerfile multi-stage" "${CLI[@]}" skills run parse_dockerfile --input-file "$FIXTURES_ROOT/dockerfile/multi-stage.Dockerfile" --format pretty
run_ok "fixture parse_dockerfile sensitive env" "${CLI[@]}" skills run parse_dockerfile --input-file "$FIXTURES_ROOT/dockerfile/sensitive-env.Dockerfile" --format pretty
run_ok "fixture parse_dockerfile add copy" "${CLI[@]}" skills run parse_dockerfile --input-file "$FIXTURES_ROOT/dockerfile/add-copy.Dockerfile" --format pretty
run_ok "fixture parse_dockerfile malformed" "${CLI[@]}" skills run parse_dockerfile --input-file "$FIXTURES_ROOT/dockerfile/malformed.Dockerfile" --format pretty
run_ok "fixture parse_github_actions_workflow basic" "${CLI[@]}" skills run parse_github_actions_workflow --input-file "$FIXTURES_ROOT/github-actions/basic-workflow.yml" --format pretty
run_ok "fixture parse_github_actions_workflow permissions" "${CLI[@]}" skills run parse_github_actions_workflow --input-file "$FIXTURES_ROOT/github-actions/permissions-workflow.yml" --format pretty
run_ok "fixture parse_github_actions_workflow reusable" "${CLI[@]}" skills run parse_github_actions_workflow --input-file "$FIXTURES_ROOT/github-actions/reusable-workflow.yml" --format pretty
run_ok "fixture parse_github_actions_workflow malformed" "${CLI[@]}" skills run parse_github_actions_workflow --input-file "$FIXTURES_ROOT/github-actions/malformed-workflow.yml" --format pretty
smoke_section "plugin:scanner-normalize"

run_ok "fixture parse_trufflehog_ndjson git results" "${CLI[@]}" skills run parse_trufflehog_ndjson --input-file "$FIXTURES_ROOT/trufflehog/git-results.ndjson" --format pretty
run_ok "fixture parse_trufflehog_ndjson source metadata" "${CLI[@]}" skills run parse_trufflehog_ndjson --input-file "$FIXTURES_ROOT/trufflehog/source-metadata.ndjson" --format pretty
run_ok "fixture parse_trufflehog_ndjson malformed lines" "${CLI[@]}" skills run parse_trufflehog_ndjson --input-file "$FIXTURES_ROOT/trufflehog/malformed-lines.ndjson" --format pretty
run_ok "fixture parse_trufflehog_ndjson lowercase fields" "${CLI[@]}" skills run parse_trufflehog_ndjson --input-file "$FIXTURES_ROOT/trufflehog/lowercase-fields.ndjson" --format pretty
run_ok_reject_output_pattern "parse_trufflehog_ndjson pretty output hides raw secrets" 'fixture-aws-secret-value' "${CLI[@]}" skills run parse_trufflehog_ndjson --input-file "$FIXTURES_ROOT/trufflehog/git-results.ndjson" --format pretty
run_ok_require_output_pattern "parse_trufflehog_ndjson pretty output includes detector summary" 'Detector names \(2\)' "${CLI[@]}" skills run parse_trufflehog_ndjson --input-file "$FIXTURES_ROOT/trufflehog/git-results.ndjson" --format pretty
run_ok "fixture parse_sarif codeql results" "${CLI[@]}" skills run parse_sarif --input-file "$FIXTURES_ROOT/sarif/codeql-results.sarif" --format pretty
run_ok "fixture parse_sarif multi run" "${CLI[@]}" skills run parse_sarif --input-file "$FIXTURES_ROOT/sarif/multi-run.sarif" --format pretty
run_ok "fixture parse_sarif malformed shapes" "${CLI[@]}" skills run parse_sarif --input-file "$FIXTURES_ROOT/sarif/malformed-shapes.sarif" --format pretty
run_ok "fixture parse_sarif minimal" "${CLI[@]}" skills run parse_sarif --input-file "$FIXTURES_ROOT/sarif/minimal.sarif" --format pretty
run_ok_require_output_pattern "parse_sarif pretty output includes result levels" 'Result levels \(2\)' "${CLI[@]}" skills run parse_sarif --input-file "$FIXTURES_ROOT/sarif/codeql-results.sarif" --format pretty
run_ok_require_output_pattern "parse_sarif pretty output includes location refs" 'src/app\[.\]ts:42' "${CLI[@]}" skills run parse_sarif --input-file "$FIXTURES_ROOT/sarif/codeql-results.sarif" --format pretty
smoke_section "plugin:scanner-normalize"

run_ok "fixture parse_semgrep_json results" "${CLI[@]}" skills run parse_semgrep_json --input-file "$FIXTURES_ROOT/scanners/semgrep-results.json" --format pretty
run_ok_require_output_pattern "parse_semgrep_json pretty output includes result count" 'Result count: 2' "${CLI[@]}" skills run parse_semgrep_json --input-file "$FIXTURES_ROOT/scanners/semgrep-results.json" --format pretty
run_ok "fixture parse_checkov_json results" "${CLI[@]}" skills run parse_checkov_json --input-file "$FIXTURES_ROOT/scanners/checkov-results.json" --format pretty
run_ok_require_output_pattern "parse_checkov_json pretty output includes failed count" 'Failed count: 1' "${CLI[@]}" skills run parse_checkov_json --input-file "$FIXTURES_ROOT/scanners/checkov-results.json" --format pretty
run_ok "fixture parse_grype_json results" "${CLI[@]}" skills run parse_grype_json --input-file "$FIXTURES_ROOT/scanners/grype-results.json" --format pretty
run_ok_require_output_pattern "parse_grype_json pretty output includes match count" 'Match count: 1' "${CLI[@]}" skills run parse_grype_json --input-file "$FIXTURES_ROOT/scanners/grype-results.json" --format pretty

SCANNER_NORMALIZE_INPUT="$TMP_ROOT/semgrep.parsed.json"
SCANNER_DEDUPE_INPUT="$TMP_ROOT/semgrep.normalized.json"
SCANNER_SUMMARY_INPUT="$TMP_ROOT/semgrep.deduped.json"
SCANNER_MERGE_INPUT="$TMP_ROOT/scanner.merge-input.json"
SCANNER_DEDUPE_SCRIPT="$TMP_ROOT/scanner-normalize-dedupe.sh"
cat >"$SCANNER_DEDUPE_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_semgrep_json --input-file "$FIXTURES_ROOT/scanners/semgrep-results.json" > "$SCANNER_NORMALIZE_INPUT"
pnpm --filter @security-workbench/cli start skills run normalize_scanner_results --input-file "$SCANNER_NORMALIZE_INPUT" --format pretty
pnpm --filter @security-workbench/cli start skills run normalize_scanner_results --input-file "$SCANNER_NORMALIZE_INPUT" > "$SCANNER_DEDUPE_INPUT"
pnpm --filter @security-workbench/cli start skills run dedupe_scanner_results --input-file "$SCANNER_DEDUPE_INPUT" > "$SCANNER_SUMMARY_INPUT"
pnpm --filter @security-workbench/cli start skills run dedupe_scanner_results --input-file "$SCANNER_DEDUPE_INPUT" --format pretty
pnpm --filter @security-workbench/cli start skills run scanner_summary --input-file "$SCANNER_SUMMARY_INPUT" --format pretty
node -e 'const fs=require("node:fs"); const value=JSON.parse(fs.readFileSync(process.argv[1], "utf8")); fs.writeFileSync(process.argv[2], JSON.stringify({ inputs: [value, value] }));' "$SCANNER_SUMMARY_INPUT" "$SCANNER_MERGE_INPUT"
pnpm --filter @security-workbench/cli start skills run merge_scanner_results --input-file "$SCANNER_MERGE_INPUT" --format pretty
SCRIPT
chmod +x "$SCANNER_DEDUPE_SCRIPT"

run_ok "fixture normalize/dedupe scanner results" "$SCANNER_DEDUPE_SCRIPT"
run_ok_require_output_pattern "normalize_scanner_results pretty output includes normalized count" 'Normalized result count: 2' "$SCANNER_DEDUPE_SCRIPT"
run_ok_require_output_pattern "dedupe_scanner_results pretty output includes unique count" 'Unique result count: 2' "$SCANNER_DEDUPE_SCRIPT"
run_ok_require_output_pattern "scanner_summary pretty output includes summarized count" 'Summarized result count: 2' "$SCANNER_DEDUPE_SCRIPT"
run_ok_require_output_pattern "merge_scanner_results pretty output includes merged count" 'Merged result count: 2' "$SCANNER_DEDUPE_SCRIPT"
smoke_section "plugin:certificates"

run_ok "skills describe parse_pem_certificate --format table" "${CLI[@]}" skills describe parse_pem_certificate --format table
run_ok "skills describe review_certificate --format table" "${CLI[@]}" skills describe review_certificate --format table
run_ok_require_output_pattern "reviewer list includes review_certificate" '^review_certificate[[:space:]]' "${CLI[@]}" skills list --category reviewer --format tsv
run_expect_fail "parse_pem_certificate rejects no certificate block" "${CLI[@]}" skills run parse_pem_certificate --input 'not a certificate'
run_expect_fail "review_certificate rejects raw certificate-like object" "${CLI[@]}" skills run review_certificate --input '{"subject":"CN=raw"}'
run_ok "fixture parse_pem_certificate example cert" "${CLI[@]}" skills run parse_pem_certificate --input-file "$FIXTURES_ROOT/certificates/example-cert.pem" --format pretty
run_ok_require_output_pattern "parse_pem_certificate pretty output includes certificate count" 'Valid certificate count: 1' "${CLI[@]}" skills run parse_pem_certificate --input-file "$FIXTURES_ROOT/certificates/example-cert.pem" --format pretty

CERT_REVIEW_INPUT="$TMP_ROOT/certificate.parsed.json"
CERT_REVIEW_SCRIPT="$TMP_ROOT/review-certificate.sh"
cat >"$CERT_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_pem_certificate --input-file "$FIXTURES_ROOT/certificates/example-cert.pem" > "$CERT_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_certificate --input-file "$CERT_REVIEW_INPUT" --format pretty
SCRIPT
chmod +x "$CERT_REVIEW_SCRIPT"

run_ok "fixture review_certificate example cert" "$CERT_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_certificate pretty output includes CA certificate signal" 'certificate\.ca_certificate_present' "$CERT_REVIEW_SCRIPT"

smoke_section "plugin:core-reviewers"

run_ok "skills describe review_jwt --format table" "${CLI[@]}" skills describe review_jwt --format table
run_ok_require_output_pattern "reviewer list includes review_jwt" '^review_jwt[[:space:]]' "${CLI[@]}" skills list --category reviewer --format tsv

smoke_section "plugin:sbom"

run_ok "skills describe review_sbom --format table" "${CLI[@]}" skills describe review_sbom --format table
run_ok_require_output_pattern "reviewer list includes review_sbom" '^review_sbom[[:space:]]' "${CLI[@]}" skills list --category reviewer --format tsv

smoke_section "plugin:packages"

run_ok "skills describe review_package --format table" "${CLI[@]}" skills describe review_package --format table
run_ok_require_output_pattern "reviewer list includes review_package" '^review_package[[:space:]]' "${CLI[@]}" skills list --category reviewer --format tsv
run_expect_fail "review_package rejects raw package-like object" "${CLI[@]}" skills run review_package --input '{"name":"raw-package"}'

smoke_section "plugin:core-reviewers"

run_ok_require_output_pattern "reviewer list includes review_security_headers" '^review_security_headers[[:space:]]' "${CLI[@]}" skills list --category reviewer --format tsv
run_expect_fail "review_jwt rejects raw claim-like object" "${CLI[@]}" skills run review_jwt --input '{"sub":"123"}'

smoke_section "plugin:sbom"

run_expect_fail "review_sbom rejects raw package-like object" "${CLI[@]}" skills run review_sbom --input '{"name":"raw-package"}'

smoke_section "plugin:core-reviewers"

run_expect_fail "review_security_headers rejects raw header-like object" "${CLI[@]}" skills run review_security_headers --input '{"server":"example"}'

JWT_REVIEW_INPUT="$TMP_ROOT/jwt.parsed.json"
JWT_REVIEW_SCRIPT="$TMP_ROOT/review-jwt.sh"
cat >"$JWT_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_jwt --input-file "$FIXTURES_ROOT/jwt/alg-none.jwt" > "$JWT_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_jwt --input-file "$JWT_REVIEW_INPUT" --format pretty
SCRIPT
chmod +x "$JWT_REVIEW_SCRIPT"

run_ok "fixture review_jwt alg none" "$JWT_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_jwt pretty output includes alg none signal" 'jwt\.unsecured_algorithm_observed' "$JWT_REVIEW_SCRIPT"

smoke_section "plugin:sbom"

SBOM_REVIEW_INPUT="$TMP_ROOT/sbom.parsed.json"
SBOM_REVIEW_SCRIPT="$TMP_ROOT/review-sbom.sh"
cat >"$SBOM_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_sbom --input-file "$FIXTURES_ROOT/sbom/cyclonedx.json" > "$SBOM_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_sbom --input-file "$SBOM_REVIEW_INPUT" --format pretty
SCRIPT
chmod +x "$SBOM_REVIEW_SCRIPT"

run_ok "fixture parse_sbom CycloneDX" "${CLI[@]}" skills run parse_sbom --input-file "$FIXTURES_ROOT/sbom/cyclonedx.json" --format pretty
run_ok_require_output_pattern "parse_sbom CycloneDX pretty output includes component count" 'Component count: 3' "${CLI[@]}" skills run parse_sbom --input-file "$FIXTURES_ROOT/sbom/cyclonedx.json" --format pretty
run_ok "fixture parse_sbom SPDX" "${CLI[@]}" skills run parse_sbom --input-file "$FIXTURES_ROOT/sbom/spdx.json" --format pretty
run_ok_require_output_pattern "parse_sbom SPDX pretty output includes relationship count" 'Relationship count: 2' "${CLI[@]}" skills run parse_sbom --input-file "$FIXTURES_ROOT/sbom/spdx.json" --format pretty
run_ok "fixture review_sbom CycloneDX" "$SBOM_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_sbom pretty output includes missing version signal" 'sbom\.component_version_not_observed' "$SBOM_REVIEW_SCRIPT"

smoke_section "plugin:packages"

run_ok "fixture parse_lockfiles package lock" "${CLI[@]}" skills run parse_lockfiles --input-file "$FIXTURES_ROOT/lockfiles/package-lock.json" --format pretty
run_ok "fixture parse_lockfiles pnpm lock" "${CLI[@]}" skills run parse_lockfiles --input-file "$FIXTURES_ROOT/lockfiles/pnpm-lock.yaml" --format pretty
run_ok "fixture parse_lockfiles yarn lock" "${CLI[@]}" skills run parse_lockfiles --input-file "$FIXTURES_ROOT/lockfiles/yarn.lock" --format pretty
run_ok_require_output_pattern "parse_lockfiles pretty output includes package count" 'Package count: 2' "${CLI[@]}" skills run parse_lockfiles --input-file "$FIXTURES_ROOT/lockfiles/package-lock.json" --format pretty

PACKAGE_REVIEW_MANIFEST_INPUT="$TMP_ROOT/package.parsed.json"
PACKAGE_REVIEW_LOCKFILE_INPUT="$TMP_ROOT/lockfile.parsed.json"
PACKAGE_REVIEW_MANIFEST_SCRIPT="$TMP_ROOT/review-package-manifest.sh"
PACKAGE_REVIEW_LOCKFILE_SCRIPT="$TMP_ROOT/review-package-lockfile.sh"
cat >"$PACKAGE_REVIEW_MANIFEST_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_package_json --input-file "$FIXTURES_ROOT/package-json/basic-package.json" > "$PACKAGE_REVIEW_MANIFEST_INPUT"
pnpm --filter @security-workbench/cli start skills run review_package --input-file "$PACKAGE_REVIEW_MANIFEST_INPUT" --format pretty
SCRIPT
chmod +x "$PACKAGE_REVIEW_MANIFEST_SCRIPT"

cat >"$PACKAGE_REVIEW_LOCKFILE_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_lockfiles --input-file "$FIXTURES_ROOT/lockfiles/package-lock.json" > "$PACKAGE_REVIEW_LOCKFILE_INPUT"
pnpm --filter @security-workbench/cli start skills run review_package --input-file "$PACKAGE_REVIEW_LOCKFILE_INPUT" --format pretty
SCRIPT
chmod +x "$PACKAGE_REVIEW_LOCKFILE_SCRIPT"

run_ok "fixture review_package package manifest" "$PACKAGE_REVIEW_MANIFEST_SCRIPT"
run_ok_require_output_pattern "review_package manifest pretty output includes package manager signal" 'package\.package_manager_not_observed' "$PACKAGE_REVIEW_MANIFEST_SCRIPT"
run_ok "fixture review_package package lockfile" "$PACKAGE_REVIEW_LOCKFILE_SCRIPT"
run_ok_require_output_pattern "review_package lockfile pretty output includes dependency graph signal" 'package\.lockfile_dependency_graph_observed' "$PACKAGE_REVIEW_LOCKFILE_SCRIPT"

smoke_section "plugin:core-parsers"

run_ok "fixture parse_http_headers duplicate headers" "${CLI[@]}" skills run parse_http_headers --input-file "$FIXTURES_ROOT/http-headers/duplicate-headers.txt" --format pretty
run_ok "fixture parse_http_headers malformed headers" "${CLI[@]}" skills run parse_http_headers --input-file "$FIXTURES_ROOT/http-headers/malformed-headers.txt" --format pretty

SECURITY_HEADERS_REVIEW_INPUT="$TMP_ROOT/security-headers.parsed.json"
SECURITY_HEADERS_REVIEW_SCRIPT="$TMP_ROOT/review-security-headers.sh"
cat >"$SECURITY_HEADERS_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_http_headers --input-file "$FIXTURES_ROOT/http-headers/security-headers.txt" > "$SECURITY_HEADERS_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_security_headers --input-file "$SECURITY_HEADERS_REVIEW_INPUT" --format pretty
SCRIPT
chmod +x "$SECURITY_HEADERS_REVIEW_SCRIPT"

run_ok "fixture review_security_headers security headers" "$SECURITY_HEADERS_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_security_headers pretty output includes cookie secure signal" 'security_headers\.cookie_secure_attribute_not_observed' "$SECURITY_HEADERS_REVIEW_SCRIPT"
smoke_section "plugin:email"

run_ok "skills describe parse_email_headers --format table" "${CLI[@]}" skills describe parse_email_headers --format table
run_ok "skills describe review_email_header --format table" "${CLI[@]}" skills describe review_email_header --format table
run_ok_require_output_pattern "reviewer list includes review_email_header" '^review_email_header[[:space:]]' "${CLI[@]}" skills list --category reviewer --format tsv
run_expect_fail "review_email_header rejects raw header-like object" "${CLI[@]}" skills run review_email_header --input '{"from":"alerts@example.com"}'
run_ok "parse_email_headers from file" "${CLI[@]}" skills run parse_email_headers --input-file "$TMP_ROOT/headers.txt"
run_ok "fixture parse_email_headers sample" "${CLI[@]}" skills run parse_email_headers --input-file "$FIXTURES_ROOT/email/sample-headers.txt" --format pretty

EMAIL_HEADER_REVIEW_INPUT="$TMP_ROOT/email-headers.parsed.json"
EMAIL_HEADER_REVIEW_SCRIPT="$TMP_ROOT/review-email-header.sh"
cat >"$EMAIL_HEADER_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_email_headers --input-file "$FIXTURES_ROOT/email/sample-headers.txt" > "$EMAIL_HEADER_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_email_header --input-file "$EMAIL_HEADER_REVIEW_INPUT" --format pretty
SCRIPT
chmod +x "$EMAIL_HEADER_REVIEW_SCRIPT"

run_ok "fixture review_email_header sample" "$EMAIL_HEADER_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_email_header pretty output includes missing auth results signal" 'email_header\.authentication_results_not_observed' "$EMAIL_HEADER_REVIEW_SCRIPT"

smoke_section "plugin:core-parsers"

run_ok "fixture parse_csv assets" "${CLI[@]}" skills run parse_csv --input-file "$FIXTURES_ROOT/csv/assets.csv" --format pretty
run_ok "fixture parse_csv irregular rows" "${CLI[@]}" skills run parse_csv --input-file "$FIXTURES_ROOT/csv/irregular-rows.csv" --format pretty
run_ok "fixture parse_yaml app config" "${CLI[@]}" skills run parse_yaml --input-file "$FIXTURES_ROOT/yaml/app-config.yaml" --format pretty
run_ok "fixture parse_yaml multi-document" "${CLI[@]}" skills run parse_yaml --input-file "$FIXTURES_ROOT/yaml/multi-document.yaml" --format pretty

smoke_section "plugin:packages"

run_ok "fixture parse_package_json basic" "${CLI[@]}" skills run parse_package_json --input-file "$FIXTURES_ROOT/package-json/basic-package.json" --format pretty
smoke_section "plugin:network-registries"

run_ok "fixture parse_ip_prefix_list mixed prefixes" "${CLI[@]}" skills run parse_ip_prefix_list --input-file "$FIXTURES_ROOT/ip-prefixes/mixed-prefixes.txt" --format pretty
run_ok "fixture parse_ip_prefix_list malformed prefixes" "${CLI[@]}" skills run parse_ip_prefix_list --input-file "$FIXTURES_ROOT/ip-prefixes/malformed-prefixes.txt" --format pretty
run_ok_require_output_pattern "parse_ip_prefix_list pretty output includes IPv6 count" 'IPv6 entries: 2' "${CLI[@]}" skills run parse_ip_prefix_list --input-file "$FIXTURES_ROOT/ip-prefixes/mixed-prefixes.txt" --format pretty
run_ok_require_output_pattern "parse_ip_prefix_list pretty output includes duplicate summary" 'Duplicate entries: 1' "${CLI[@]}" skills run parse_ip_prefix_list --input-file "$FIXTURES_ROOT/ip-prefixes/mixed-prefixes.txt" --format pretty
run_ok "fixture parse_asn_list ASN list" "${CLI[@]}" skills run parse_asn_list --input-file "$FIXTURES_ROOT/asn/asn-list.txt" --format pretty
run_ok "fixture parse_asn_list malformed ASN list" "${CLI[@]}" skills run parse_asn_list --input-file "$FIXTURES_ROOT/asn/malformed-asn-list.txt" --format pretty
run_ok_require_output_pattern "parse_asn_list pretty output includes unique ASN count" 'Unique ASNs: 3' "${CLI[@]}" skills run parse_asn_list --input-file "$FIXTURES_ROOT/asn/asn-list.txt" --format pretty
run_ok_require_output_pattern "parse_asn_list pretty output includes duplicate summary" 'Duplicate entries: 1' "${CLI[@]}" skills run parse_asn_list --input-file "$FIXTURES_ROOT/asn/asn-list.txt" --format pretty
run_ok "fixture parse_asn_allow_deny_list policy list" "${CLI[@]}" skills run parse_asn_allow_deny_list --input-file "$FIXTURES_ROOT/asn/asn-allow-deny-list.txt" --format pretty
run_ok "fixture parse_asn_allow_deny_list malformed policy list" "${CLI[@]}" skills run parse_asn_allow_deny_list --input-file "$FIXTURES_ROOT/asn/malformed-asn-allow-deny-list.txt" --format pretty
run_ok_require_output_pattern "parse_asn_allow_deny_list pretty output includes conflict summary" 'Conflicting entries: 1' "${CLI[@]}" skills run parse_asn_allow_deny_list --input-file "$FIXTURES_ROOT/asn/asn-allow-deny-list.txt" --format pretty
run_ok_require_output_pattern "parse_asn_allow_deny_list pretty output includes deny count" 'Deny entries: 2' "${CLI[@]}" skills run parse_asn_allow_deny_list --input-file "$FIXTURES_ROOT/asn/asn-allow-deny-list.txt" --format pretty
run_ok "fixture parse_asn_observations observations" "${CLI[@]}" skills run parse_asn_observations --input-file "$FIXTURES_ROOT/asn/asn-observations.txt" --format pretty
run_ok "fixture parse_asn_observations malformed observations" "${CLI[@]}" skills run parse_asn_observations --input-file "$FIXTURES_ROOT/asn/malformed-asn-observations.txt" --format pretty
run_ok_require_output_pattern "parse_asn_observations pretty output includes repeated summary" 'Repeated ASNs: 1' "${CLI[@]}" skills run parse_asn_observations --input-file "$FIXTURES_ROOT/asn/asn-observations.txt" --format pretty
run_ok_require_output_pattern "parse_asn_observations pretty output includes source summary" 'With indicator/source/timestamp: 4/3/1' "${CLI[@]}" skills run parse_asn_observations --input-file "$FIXTURES_ROOT/asn/asn-observations.txt" --format pretty
run_ok "fixture parse_bgp_prefix_table prefix table" "${CLI[@]}" skills run parse_bgp_prefix_table --input-file "$FIXTURES_ROOT/asn/bgp-prefix-table.txt" --format pretty
run_ok "fixture parse_bgp_prefix_table malformed prefix table" "${CLI[@]}" skills run parse_bgp_prefix_table --input-file "$FIXTURES_ROOT/asn/malformed-bgp-prefix-table.txt" --format pretty
run_ok_require_output_pattern "parse_bgp_prefix_table pretty output includes conflict summary" 'Conflicting prefixes: 1' "${CLI[@]}" skills run parse_bgp_prefix_table --input-file "$FIXTURES_ROOT/asn/bgp-prefix-table.txt" --format pretty
run_ok_require_output_pattern "parse_bgp_prefix_table pretty output includes IPv6 count" 'IPv6 prefixes: 1' "${CLI[@]}" skills run parse_bgp_prefix_table --input-file "$FIXTURES_ROOT/asn/bgp-prefix-table.txt" --format pretty
run_ok "fixture parse_rir_delegated_stats delegated stats" "${CLI[@]}" skills run parse_rir_delegated_stats --input-file "$FIXTURES_ROOT/asn/rir-delegated-stats.txt" --format pretty
run_ok "fixture parse_rir_delegated_stats malformed delegated stats" "${CLI[@]}" skills run parse_rir_delegated_stats --input-file "$FIXTURES_ROOT/asn/malformed-rir-delegated-stats.txt" --format pretty
run_ok_require_output_pattern "parse_rir_delegated_stats pretty output includes valid record count" 'Valid records: 5' "${CLI[@]}" skills run parse_rir_delegated_stats --input-file "$FIXTURES_ROOT/asn/rir-delegated-stats.txt" --format pretty
run_ok_require_output_pattern "parse_rir_delegated_stats pretty output includes resource type counts" 'ASN/IPv4/IPv6 records: 1/1/1' "${CLI[@]}" skills run parse_rir_delegated_stats --input-file "$FIXTURES_ROOT/asn/rir-delegated-stats.txt" --format pretty
run_ok "fixture parse_routeviews_prefix2as_snapshot prefix2as snapshot" "${CLI[@]}" skills run parse_routeviews_prefix2as_snapshot --input-file "$FIXTURES_ROOT/asn/routeviews-prefix2as-snapshot.txt" --format pretty
run_ok "fixture parse_routeviews_prefix2as_snapshot malformed prefix2as snapshot" "${CLI[@]}" skills run parse_routeviews_prefix2as_snapshot --input-file "$FIXTURES_ROOT/asn/malformed-routeviews-prefix2as-snapshot.txt" --format pretty
run_ok_require_output_pattern "parse_routeviews_prefix2as_snapshot pretty output includes valid entry count" 'Valid entries: 5' "${CLI[@]}" skills run parse_routeviews_prefix2as_snapshot --input-file "$FIXTURES_ROOT/asn/routeviews-prefix2as-snapshot.txt" --format pretty
run_ok_require_output_pattern "parse_routeviews_prefix2as_snapshot pretty output includes conflict count" 'Conflicting prefixes: 1' "${CLI[@]}" skills run parse_routeviews_prefix2as_snapshot --input-file "$FIXTURES_ROOT/asn/routeviews-prefix2as-snapshot.txt" --format pretty
run_ok "fixture normalize_network_registry_snapshot registry snapshot" "${CLI[@]}" skills run normalize_network_registry_snapshot --input-file "$FIXTURES_ROOT/asn/network-registry-snapshot.json" --format pretty
run_ok_require_output_pattern "normalize_network_registry_snapshot pretty output includes prefix records" 'Prefix records: 5' "${CLI[@]}" skills run normalize_network_registry_snapshot --input-file "$FIXTURES_ROOT/asn/network-registry-snapshot.json" --format pretty
run_ok_require_output_pattern "normalize_network_registry_snapshot pretty output includes ASN policy conflict count" 'ASN policy conflicts: 1' "${CLI[@]}" skills run normalize_network_registry_snapshot --input-file "$FIXTURES_ROOT/asn/network-registry-snapshot.json" --format pretty
run_ok "fixture lookup_ip_prefix_membership_local local lookup input" "${CLI[@]}" skills run lookup_ip_prefix_membership_local --input-file "$FIXTURES_ROOT/asn/network-registry-ip-lookup-input.json" --format pretty
run_ok_require_output_pattern "lookup_ip_prefix_membership_local pretty output includes matched count" 'Matched candidates: 5' "${CLI[@]}" skills run lookup_ip_prefix_membership_local --input-file "$FIXTURES_ROOT/asn/network-registry-ip-lookup-input.json" --format pretty
run_ok_require_output_pattern "lookup_ip_prefix_membership_local pretty output includes unmatched count" 'Unmatched candidates: 1' "${CLI[@]}" skills run lookup_ip_prefix_membership_local --input-file "$FIXTURES_ROOT/asn/network-registry-ip-lookup-input.json" --format pretty
run_ok "fixture lookup_asn_membership_local local lookup input" "${CLI[@]}" skills run lookup_asn_membership_local --input-file "$FIXTURES_ROOT/asn/network-registry-asn-lookup-input.json" --format pretty
run_ok_require_output_pattern "lookup_asn_membership_local pretty output includes matched count" 'Matched ASNs: 3' "${CLI[@]}" skills run lookup_asn_membership_local --input-file "$FIXTURES_ROOT/asn/network-registry-asn-lookup-input.json" --format pretty
run_ok_require_output_pattern "lookup_asn_membership_local pretty output includes unmatched count" 'Unmatched ASNs: 1' "${CLI[@]}" skills run lookup_asn_membership_local --input-file "$FIXTURES_ROOT/asn/network-registry-asn-lookup-input.json" --format pretty

PREFIX_MEMBERSHIP_REVIEW_INPUT="$TMP_ROOT/ip-prefix-membership.lookup.json"
PREFIX_MEMBERSHIP_REVIEW_SCRIPT="$TMP_ROOT/review-prefix-membership.sh"
cat >"$PREFIX_MEMBERSHIP_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run lookup_ip_prefix_membership_local --input-file "$FIXTURES_ROOT/asn/network-registry-ip-lookup-input.json" > "$PREFIX_MEMBERSHIP_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_prefix_membership --input-file "$PREFIX_MEMBERSHIP_REVIEW_INPUT" --format pretty --unsafe
SCRIPT
chmod +x "$PREFIX_MEMBERSHIP_REVIEW_SCRIPT"

run_ok "fixture review_prefix_membership local lookup output" "$PREFIX_MEMBERSHIP_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_prefix_membership pretty output includes origin conflict signal" 'network\.prefix\.origin_conflict_match_observed' "$PREFIX_MEMBERSHIP_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_prefix_membership pretty output includes concentration signal" 'network\.prefix\.origin_asn_concentration_observed' "$PREFIX_MEMBERSHIP_REVIEW_SCRIPT"

ASN_MEMBERSHIP_REVIEW_INPUT="$TMP_ROOT/asn-membership.lookup.json"
ASN_MEMBERSHIP_REVIEW_SCRIPT="$TMP_ROOT/review-asn-membership.sh"
cat >"$ASN_MEMBERSHIP_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run lookup_asn_membership_local --input-file "$FIXTURES_ROOT/asn/network-registry-asn-lookup-input.json" > "$ASN_MEMBERSHIP_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_asn_membership --input-file "$ASN_MEMBERSHIP_REVIEW_INPUT" --format pretty --unsafe
SCRIPT
chmod +x "$ASN_MEMBERSHIP_REVIEW_SCRIPT"

run_ok "fixture review_asn_membership local lookup output" "$ASN_MEMBERSHIP_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_asn_membership pretty output includes deny policy signal" 'network\.asn\.deny_policy_match_observed' "$ASN_MEMBERSHIP_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_asn_membership pretty output includes policy conflict signal" 'network\.asn\.policy_conflict_observed' "$ASN_MEMBERSHIP_REVIEW_SCRIPT"

smoke_section "plugin:mac-oui"

run_ok "fixture parse_mac_address_lists MAC list" "${CLI[@]}" skills run parse_mac_address_lists --input-file "$FIXTURES_ROOT/mac-oui/mac-address-list.txt" --format pretty
run_ok "fixture parse_mac_address_lists malformed MAC list" "${CLI[@]}" skills run parse_mac_address_lists --input-file "$FIXTURES_ROOT/mac-oui/malformed-mac-address-list.txt" --format pretty
run_ok_require_output_pattern "parse_mac_address_lists pretty output includes unique MAC count" 'Unique MACs: 3' "${CLI[@]}" skills run parse_mac_address_lists --input-file "$FIXTURES_ROOT/mac-oui/mac-address-list.txt" --format pretty
run_ok_require_output_pattern "parse_mac_address_lists pretty output includes duplicate summary" 'Duplicate entries: 1' "${CLI[@]}" skills run parse_mac_address_lists --input-file "$FIXTURES_ROOT/mac-oui/mac-address-list.txt" --format pretty
run_ok "fixture parse_oui_registry_snapshots OUI registry snapshot" "${CLI[@]}" skills run parse_oui_registry_snapshots --input-file "$FIXTURES_ROOT/mac-oui/oui-registry-snapshot.txt" --format pretty
run_ok "fixture parse_oui_registry_snapshots malformed OUI registry snapshot" "${CLI[@]}" skills run parse_oui_registry_snapshots --input-file "$FIXTURES_ROOT/mac-oui/malformed-oui-registry-snapshot.txt" --format pretty
run_ok_require_output_pattern "parse_oui_registry_snapshots pretty output includes conflict summary" 'Conflicting assignments: 1' "${CLI[@]}" skills run parse_oui_registry_snapshots --input-file "$FIXTURES_ROOT/mac-oui/oui-registry-snapshot.txt" --format pretty
run_ok_require_output_pattern "parse_oui_registry_snapshots pretty output includes duplicate summary" 'Duplicate assignments: 1' "${CLI[@]}" skills run parse_oui_registry_snapshots --input-file "$FIXTURES_ROOT/mac-oui/oui-registry-snapshot.txt" --format pretty
run_ok "fixture normalize_oui_registry_snapshot raw snapshot" "${CLI[@]}" skills run normalize_oui_registry_snapshot --input-file "$FIXTURES_ROOT/mac-oui/oui-registry-snapshot.txt" --format pretty
run_ok_require_output_pattern "normalize_oui_registry_snapshot pretty output includes normalized record count" 'Normalized records: 3' "${CLI[@]}" skills run normalize_oui_registry_snapshot --input-file "$FIXTURES_ROOT/mac-oui/oui-registry-snapshot.txt" --format pretty
run_ok "fixture lookup_mac_vendor_local local lookup input" "${CLI[@]}" skills run lookup_mac_vendor_local --input-file "$FIXTURES_ROOT/mac-oui/mac-vendor-lookup-input.json" --format pretty
run_ok_require_output_pattern "lookup_mac_vendor_local pretty output includes matched count" 'Matched MACs: 3' "${CLI[@]}" skills run lookup_mac_vendor_local --input-file "$FIXTURES_ROOT/mac-oui/mac-vendor-lookup-input.json" --format pretty
run_ok_require_output_pattern "lookup_mac_vendor_local pretty output includes unmatched count" 'Unmatched MACs: 1' "${CLI[@]}" skills run lookup_mac_vendor_local --input-file "$FIXTURES_ROOT/mac-oui/mac-vendor-lookup-input.json" --format pretty
smoke_section "plugin:core-utilities"

run_ok "fixture extract_iocs mixed" "${CLI[@]}" skills run extract_iocs --input-file "$FIXTURES_ROOT/iocs/mixed-iocs.txt" --format pretty
run_ok "fixture normalize_indicators defanged" "${CLI[@]}" skills run normalize_indicators --input-file "$FIXTURES_ROOT/iocs/defanged-indicators.txt" --format pretty
run_ok_require_output_pattern "normalize_indicators fixture output includes email type" 'email_address' "${CLI[@]}" skills run normalize_indicators --input-file "$FIXTURES_ROOT/iocs/defanged-indicators.txt" --format pretty

smoke_section "plugin:url-triage"

run_ok "fixture extract_defanged_urls defanged" "${CLI[@]}" skills run extract_defanged_urls --input-file "$FIXTURES_ROOT/iocs/defanged-indicators.txt" --format pretty
run_ok_require_output_pattern "extract_defanged_urls fixture output includes artifact type" 'defanged_url_extraction' "${CLI[@]}" skills run extract_defanged_urls --input-file "$FIXTURES_ROOT/iocs/defanged-indicators.txt" --format pretty

URL_REVIEW_INPUT="$TMP_ROOT/defanged-urls.parsed.json"
URL_REVIEW_SCRIPT="$TMP_ROOT/review-url.sh"
cat >"$URL_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run extract_defanged_urls --input-file "$FIXTURES_ROOT/iocs/defanged-indicators.txt" > "$URL_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_url --input-file "$URL_REVIEW_INPUT" --format pretty
SCRIPT
chmod +x "$URL_REVIEW_SCRIPT"

run_ok "fixture review_url defanged URLs" "$URL_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_url pretty output includes query parameter signal" 'url\.query_parameters_observed' "$URL_REVIEW_SCRIPT"

run_ok_require_output_pattern "extract_iocs pretty output defangs URLs" 'hxxps://evil\[.\]example\[.\]com/path' "${CLI[@]}" skills run extract_iocs --input-file "$FIXTURES_ROOT/iocs/mixed-iocs.txt" --format pretty
run_ok_reject_output_pattern "extract_iocs pretty output hides raw URLs" 'https://evil\.example\.com/path' "${CLI[@]}" skills run extract_iocs --input-file "$FIXTURES_ROOT/iocs/mixed-iocs.txt" --format pretty
run_ok_require_output_pattern "extract_iocs unsafe pretty output allows raw URLs" 'https://evil\.example\.com/path' "${CLI[@]}" skills run extract_iocs --input-file "$FIXTURES_ROOT/iocs/mixed-iocs.txt" --format pretty --unsafe
run_expect_fail "skills run rejects unsafe with json format" "${CLI[@]}" skills run extract_iocs --input-file "$FIXTURES_ROOT/iocs/mixed-iocs.txt" --format json --unsafe

smoke_section "plugin:browser-extension"

run_ok "skills describe parse_browser_extension_manifest --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_browser_extension_manifest --format table

smoke_section "plugin:network-registries"

run_ok "skills describe parse_ip_prefix_list --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_ip_prefix_list --format table

run_ok "skills describe parse_asn_list --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_asn_list --format table

run_ok "skills describe parse_asn_allow_deny_list --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_asn_allow_deny_list --format table

run_ok "skills describe parse_asn_observations --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_asn_observations --format table

run_ok "skills describe parse_bgp_prefix_table --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_bgp_prefix_table --format table

run_ok "skills describe parse_rir_delegated_stats --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_rir_delegated_stats --format table

run_ok "skills describe parse_routeviews_prefix2as_snapshot --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_routeviews_prefix2as_snapshot --format table
run_ok "skills describe normalize_network_registry_snapshot --format table" \
  pnpm --filter @security-workbench/cli start skills describe normalize_network_registry_snapshot --format table

run_ok "skills describe lookup_ip_prefix_membership_local --format table" \
  pnpm --filter @security-workbench/cli start skills describe lookup_ip_prefix_membership_local --format table

run_ok "skills describe lookup_asn_membership_local --format table" \
  pnpm --filter @security-workbench/cli start skills describe lookup_asn_membership_local --format table

run_ok "skills describe review_prefix_membership --format table" \
  pnpm --filter @security-workbench/cli start skills describe review_prefix_membership --format table

run_ok "skills describe review_asn_membership --format table" \
  pnpm --filter @security-workbench/cli start skills describe review_asn_membership --format table

smoke_section "plugin:mac-oui"

run_ok "skills describe parse_mac_address_lists --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_mac_address_lists --format table

run_ok "skills describe parse_oui_registry_snapshots --format table" \
  pnpm --filter @security-workbench/cli start skills describe parse_oui_registry_snapshots --format table

run_ok "skills describe normalize_oui_registry_snapshot --format table" \
  pnpm --filter @security-workbench/cli start skills describe normalize_oui_registry_snapshot --format table

run_ok "skills describe lookup_mac_vendor_local --format table" \
  pnpm --filter @security-workbench/cli start skills describe lookup_mac_vendor_local --format table

run_ok_require_output_pattern "parser list includes parse_ip_prefix_list" '^parse_ip_prefix_list[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "parser list includes parse_asn_list" '^parse_asn_list[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "parser list includes parse_asn_allow_deny_list" '^parse_asn_allow_deny_list[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "parser list includes parse_asn_observations" '^parse_asn_observations[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "parser list includes parse_bgp_prefix_table" '^parse_bgp_prefix_table[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "parser list includes parse_rir_delegated_stats" '^parse_rir_delegated_stats[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "parser list includes parse_routeviews_prefix2as_snapshot" '^parse_routeviews_prefix2as_snapshot[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "transform list includes normalize_network_registry_snapshot" '^normalize_network_registry_snapshot[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category transform --format tsv

run_ok_require_output_pattern "transform list includes lookup_ip_prefix_membership_local" '^lookup_ip_prefix_membership_local[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category transform --format tsv

run_ok_require_output_pattern "transform list includes lookup_asn_membership_local" '^lookup_asn_membership_local[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category transform --format tsv

run_ok_require_output_pattern "reviewer list includes review_prefix_membership" '^review_prefix_membership[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category reviewer --format tsv

run_ok_require_output_pattern "reviewer list includes review_asn_membership" '^review_asn_membership[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category reviewer --format tsv

run_ok_require_output_pattern "parser list includes parse_mac_address_lists" '^parse_mac_address_lists[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "parser list includes parse_oui_registry_snapshots" '^parse_oui_registry_snapshots[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok_require_output_pattern "transform list includes normalize_oui_registry_snapshot" '^normalize_oui_registry_snapshot[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category transform --format tsv

run_ok_require_output_pattern "transform list includes lookup_mac_vendor_local" '^lookup_mac_vendor_local[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category transform --format tsv

smoke_section "plugin:browser-extension"

run_ok_require_output_pattern "parser list includes parse_browser_extension_manifest" '^parse_browser_extension_manifest[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category parser --format tsv

run_ok "fixture parse_browser_extension_manifest v3 basic" \
  pnpm --filter @security-workbench/cli start skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-v3-basic.json" --format pretty

# Browser extension common-variant fixture coverage
run_ok "fixture parse_browser_extension_manifest v2 basic" "${CLI[@]}" skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-v2-basic.json" --format pretty
run_ok "fixture parse_browser_extension_manifest v2 broad hosts" "${CLI[@]}" skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-v2-broad-hosts.json" --format pretty
run_ok "fixture parse_browser_extension_manifest v3 dnr" "${CLI[@]}" skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-v3-dnr.json" --format pretty
run_ok "fixture parse_browser_extension_manifest firefox gecko" "${CLI[@]}" skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-firefox-gecko.json" --format pretty
run_ok "fixture parse_browser_extension_manifest firefox legacy applications" "${CLI[@]}" skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-firefox-legacy-applications.json" --format pretty
run_ok "fixture parse_browser_extension_manifest safari compatible" "${CLI[@]}" skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-safari-compatible.json" --format pretty
run_ok "fixture parse_browser_extension_manifest unknown keys" "${CLI[@]}" skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-unknown-keys.json" --format pretty

run_expect_fail "parse_browser_extension_manifest rejects invalid JSON" \
  pnpm --filter @security-workbench/cli start skills run parse_browser_extension_manifest --input '{bad json}'

run_ok "skills describe review_browser_extension_permissions --format table" \
  pnpm --filter @security-workbench/cli start skills describe review_browser_extension_permissions --format table

run_ok_require_output_pattern "reviewer list includes review_browser_extension_permissions" '^review_browser_extension_permissions[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category reviewer --format tsv

run_expect_fail "review_browser_extension_permissions rejects raw manifest" \
  pnpm --filter @security-workbench/cli start skills run review_browser_extension_permissions --input '{"manifest_version":3,"name":"Raw"}'

BROWSER_EXT_REVIEW_INPUT="$TMP_ROOT/browser-extension-v2-broad-hosts.parsed.json"
BROWSER_EXT_REVIEW_SCRIPT="$TMP_ROOT/review-browser-extension-permissions.sh"
cat >"$BROWSER_EXT_REVIEW_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-v2-broad-hosts.json" > "$BROWSER_EXT_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_browser_extension_permissions --input-file "$BROWSER_EXT_REVIEW_INPUT" --format pretty
SCRIPT
chmod +x "$BROWSER_EXT_REVIEW_SCRIPT"

run_ok "fixture review_browser_extension_permissions v2 broad hosts" "$BROWSER_EXT_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_browser_extension_permissions pretty output includes broad host signal" 'Broad host permissions \(1\)' "$BROWSER_EXT_REVIEW_SCRIPT"
run_ok_require_output_pattern "review_browser_extension_permissions pretty output includes signal type" 'browser_extension\.broad_host_permissions_present' "$BROWSER_EXT_REVIEW_SCRIPT"

smoke_section "plugin:browser-extension"

run_ok "skills describe score_browser_extension_risk --format table" \
  pnpm --filter @security-workbench/cli start skills describe score_browser_extension_risk --format table

run_ok_require_output_pattern "scoring list includes score_browser_extension_risk" '^score_browser_extension_risk[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category scoring --format tsv

run_expect_fail "score_browser_extension_risk rejects raw manifest" \
  pnpm --filter @security-workbench/cli start skills run score_browser_extension_risk --input '{"manifest_version":3,"name":"Raw"}'

BROWSER_EXT_SCORE_INPUT="$TMP_ROOT/browser-extension-v2-broad-hosts.review.json"
BROWSER_EXT_SCORE_SCRIPT="$TMP_ROOT/score-browser-extension-risk.sh"
cat >"$BROWSER_EXT_SCORE_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-v2-broad-hosts.json" > "$BROWSER_EXT_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_browser_extension_permissions --input-file "$BROWSER_EXT_REVIEW_INPUT" > "$BROWSER_EXT_SCORE_INPUT"
pnpm --filter @security-workbench/cli start skills run score_browser_extension_risk --input-file "$BROWSER_EXT_SCORE_INPUT" --format pretty
SCRIPT
chmod +x "$BROWSER_EXT_SCORE_SCRIPT"

run_ok "fixture score_browser_extension_risk v2 broad hosts" "$BROWSER_EXT_SCORE_SCRIPT"
run_ok_require_output_pattern "score_browser_extension_risk pretty output includes score" 'Browser Extension Risk Score' "$BROWSER_EXT_SCORE_SCRIPT"
run_ok_require_output_pattern "score_browser_extension_risk pretty output includes attention" 'Review attention: ' "$BROWSER_EXT_SCORE_SCRIPT"
run_ok_require_output_pattern "score_browser_extension_risk pretty output includes contribution" 'browser_extension\.all_urls_permission_present' "$BROWSER_EXT_SCORE_SCRIPT"

run_ok "skills describe generate_browser_extension_finding --format table" \
  pnpm --filter @security-workbench/cli start skills describe generate_browser_extension_finding --format table

smoke_section "plugin:browser-extension"

run_ok_require_output_pattern "output list includes generate_browser_extension_finding" '^generate_browser_extension_finding[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category output --format tsv

smoke_section "plugin:core-output"

run_ok_require_output_pattern "output list includes generate_finding" '^generate_finding[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category output --format tsv
run_ok_require_output_pattern "output list includes export_markdown" '^export_markdown[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category output --format tsv
run_ok_require_output_pattern "output list includes export_json" '^export_json[[:space:]]' \
  pnpm --filter @security-workbench/cli start skills list --category output --format tsv

run_ok "skills describe generate_finding --format table" \
  pnpm --filter @security-workbench/cli start skills describe generate_finding --format table
run_ok "skills describe export_markdown --format table" \
  pnpm --filter @security-workbench/cli start skills describe export_markdown --format table
run_ok "skills describe export_json --format table" \
  pnpm --filter @security-workbench/cli start skills describe export_json --format table

smoke_section "plugin:browser-extension"

run_expect_fail "generate_browser_extension_finding rejects raw manifest" \
  pnpm --filter @security-workbench/cli start skills run generate_browser_extension_finding --input '{"manifest_version":3,"name":"Raw"}'

BROWSER_EXT_FINDING_INPUT="$TMP_ROOT/browser-extension-v2-broad-hosts.score.json"
BROWSER_EXT_FINDING_SCRIPT="$TMP_ROOT/generate-browser-extension-finding.sh"
cat >"$BROWSER_EXT_FINDING_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start skills run parse_browser_extension_manifest --input-file "$FIXTURES_ROOT/browser-extension/manifest-v2-broad-hosts.json" > "$BROWSER_EXT_REVIEW_INPUT"
pnpm --filter @security-workbench/cli start skills run review_browser_extension_permissions --input-file "$BROWSER_EXT_REVIEW_INPUT" > "$BROWSER_EXT_SCORE_INPUT"
pnpm --filter @security-workbench/cli start skills run score_browser_extension_risk --input-file "$BROWSER_EXT_SCORE_INPUT" > "$BROWSER_EXT_FINDING_INPUT"
pnpm --filter @security-workbench/cli start skills run generate_browser_extension_finding --input-file "$BROWSER_EXT_FINDING_INPUT" --format pretty
SCRIPT
chmod +x "$BROWSER_EXT_FINDING_SCRIPT"

run_ok "fixture generate_browser_extension_finding v2 broad hosts" "$BROWSER_EXT_FINDING_SCRIPT"
run_ok_require_output_pattern "generate_browser_extension_finding pretty output includes finding" 'Browser Extension Finding' "$BROWSER_EXT_FINDING_SCRIPT"
run_ok_require_output_pattern "generate_browser_extension_finding pretty output includes score" 'Score: [0-9]+/100' "$BROWSER_EXT_FINDING_SCRIPT"
run_ok_require_output_pattern "generate_browser_extension_finding pretty output includes finding id" 'finding_browser_extension_permission_review' "$BROWSER_EXT_FINDING_SCRIPT"

STATIC_WORKFLOW_EXPORT_INPUT="$TMP_ROOT/static-analysis.workflow.json"
STATIC_EXPORT_SCRIPT="$TMP_ROOT/static-analysis-generic-exports.sh"
cat >"$STATIC_EXPORT_SCRIPT" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
pnpm --filter @security-workbench/cli start workflows run static_analysis_triage --input-file "$FIXTURES_ROOT/sarif/codeql-results.sarif" > "$STATIC_WORKFLOW_EXPORT_INPUT"
pnpm --filter @security-workbench/cli start skills run generate_finding --input-file "$STATIC_WORKFLOW_EXPORT_INPUT" --format pretty
pnpm --filter @security-workbench/cli start skills run export_markdown --input-file "$STATIC_WORKFLOW_EXPORT_INPUT" --format pretty
pnpm --filter @security-workbench/cli start skills run export_json --input-file "$STATIC_WORKFLOW_EXPORT_INPUT" --format pretty
SCRIPT
chmod +x "$STATIC_EXPORT_SCRIPT"

smoke_section "plugin:core-output"

run_ok "fixture generic output helpers static-analysis workflow" "$STATIC_EXPORT_SCRIPT"
run_ok_require_output_pattern "generate_finding/export_markdown/export_json output includes generic finding" 'generic_finding' "$STATIC_EXPORT_SCRIPT"
run_ok_require_output_pattern "export_markdown output includes markdown export" 'markdown_export' "$STATIC_EXPORT_SCRIPT"
run_ok_require_output_pattern "export_json output includes json export" 'json_export' "$STATIC_EXPORT_SCRIPT"

smoke_section "plugin:core-parsers"

run_ok "fixture parse_jwt alg none" "${CLI[@]}" skills run parse_jwt --input-file "$FIXTURES_ROOT/jwt/alg-none.jwt" --format pretty

smoke_section "source-audit"

if should_run_current_section; then
log_section "SOURCE AUDIT: suspicious API scan"
log "Expected hits: bounded CLI input reads, bounded CLI plugin-root resolution, bounded local plugin configuration persistence, bounded core workspace-plugin manifest discovery, and filesystem helpers in their tests."
log "Expected benign text hit: unicode_escape_decode description contains 'without eval'."
log "Unexpected hits: fetch, child_process, exec, spawn, network modules, or undeclared filesystem/environment use."

AUDIT_RAW="$TMP_ROOT/source-audit-raw.txt"
AUDIT_UNEXPECTED="$TMP_ROOT/source-audit-unexpected.txt"

grep -RInE '\b(fetch|XMLHttpRequest|WebSocket|child_process|exec|spawn|fork|eval|Function|process\.env|fs\.|readFile|writeFile|appendFile|rmSync|unlink|mkdir|net\.|dns\.|http\.|https\.)\b|node:fs(/promises)?' apps packages plugins --exclude-dir=node_modules --exclude-dir=dist >"$AUDIT_RAW" 2>&1 || true
cat "$AUDIT_RAW" >>"$OUT"

awk '
  /^apps\/cli\/src\/args\.ts:1:import \{ open, type FileHandle \} from "node:fs\/promises";$/ { next }
  /^apps\/cli\/tests\/args\.test\.ts:1:import \{ mkdir, mkdtemp, rm, writeFile \} from "node:fs\/promises";$/ { next }
  /^apps\/cli\/tests\/args\.test\.ts:[0-9]+:      await writeFile\(file, / { next }
  /^apps\/cli\/src\/pluginConfig\.ts:[0-9]+:import \{ constants \} from "node:fs";$/ { next }
  /^apps\/cli\/src\/pluginConfig\.ts:[0-9]+:[[:space:]]+(mkdir|unlink),$/ { next }
  /^apps\/cli\/tests\/pluginConfig\.test\.ts:[0-9]+:[[:space:]]+(mkdir|readFile|writeFile),$/ { next }
  /^apps\/cli\/src\/pluginConfig\.ts:[0-9]+:} from "node:fs\/promises";$/ { next }
  /^apps\/cli\/src\/pluginConfig\.ts:[0-9]+:[[:space:]]+(const env = options\.env \?\? process\.env;|await mkdir\(|await unlink\(|await file\.writeFile\()/ { next }
  /^apps\/cli\/tests\/pluginConfig\.test\.ts:[0-9]+:} from "node:fs\/promises";$/ { next }
  /^apps\/cli\/tests\/pluginConfig\.test\.ts:[0-9]+:[[:space:]]+(await mkdir\(|await writeFile\(|await symlink\(|await expect\(readFile\()/ { next }
  /^apps\/cli\/src\/pluginWorkspaceRoot\.ts:1:import \{ lstat, open, realpath, type FileHandle \} from "node:fs\/promises";$/ { next }
  /^apps\/cli\/tests\/pluginWorkspaceRoot\.test\.ts:1:import \{ mkdir, mkdtemp, rm, symlink, writeFile \} from "node:fs\/promises";$/ { next }
  /^apps\/cli\/tests\/pluginWorkspaceRoot\.test\.ts:[0-9]+:[[:space:]]+await (mkdir|writeFile|symlink)\(/ { next }
  /^packages\/core\/src\/workspacePluginDiscovery\.ts:1:import \{ lstat, open, opendir, realpath, type FileHandle \} from "node:fs\/promises";$/ { next }
  /^packages\/core\/tests\/workspacePluginDiscovery\.test\.ts:1:import \{ mkdir, mkdtemp, rm, symlink, writeFile \} from "node:fs\/promises";$/ { next }
  /^packages\/core\/tests\/workspacePluginDiscovery\.test\.ts:[0-9]+:[[:space:]]+await (mkdir|writeFile)\(/ { next }
  /^plugins\/core-utilities\/src\/unicodeEscapeDecode\.ts:[0-9]+:    description: "Decode common JavaScript-style Unicode and character escapes without eval\.",$/ { next }
  { print }
' "$AUDIT_RAW" >"$AUDIT_UNEXPECTED"

if [[ -s "$AUDIT_UNEXPECTED" ]]; then
  log ""
  log "SOURCE_AUDIT_RESULT=FAIL_UNEXPECTED_HITS"
  if [[ "$VERBOSE" -eq 1 ]]; then
    cat "$AUDIT_UNEXPECTED" | tee -a "$OUT"
  else
    cat "$AUDIT_UNEXPECTED" >>"$OUT"
  fi
  ASSERT_FAIL_COUNT=$((ASSERT_FAIL_COUNT+1))
  terminal_status "FAIL" "source audit"
else
  log ""
  log "SOURCE_AUDIT_RESULT=PASS_NO_UNEXPECTED_HITS"
  ASSERT_PASS_COUNT=$((ASSERT_PASS_COUNT+1))
  terminal_status "PASS" "source audit"
fi
fi

TOTAL_FAILS=$((FAIL_COUNT + EXPECTED_FAIL_FAIL_COUNT + ASSERT_FAIL_COUNT))
ELAPSED_SECONDS=$(($(date +%s) - START_EPOCH))
ELAPSED_DISPLAY="$(format_duration "$ELAPSED_SECONDS")"

log_section "SUMMARY"
log "normal_passes=$PASS_COUNT"
log "normal_failures=$FAIL_COUNT"
log "expected_failure_passes=$EXPECTED_FAIL_PASS_COUNT"
log "expected_failure_failures=$EXPECTED_FAIL_FAIL_COUNT"
log "assertion_passes=$ASSERT_PASS_COUNT"
log "assertion_failures=$ASSERT_FAIL_COUNT"
log "duration_seconds=$ELAPSED_SECONDS"
log "duration=$ELAPSED_DISPLAY"
log "output_file=$OUT"
if [[ $TOTAL_FAILS -eq 0 ]]; then
  log "OVERALL_RESULT=PASS"
  terminal_summary "PASS" "$TOTAL_FAILS" "$ELAPSED_SECONDS"
  exit 0
else
  log "OVERALL_RESULT=FAIL"
  terminal_summary "FAIL" "$TOTAL_FAILS" "$ELAPSED_SECONDS"
  exit 1
fi
