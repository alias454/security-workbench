import { describe, expect, it } from "vitest";

import {
  officialPluginProfiles,
  officialPluginRuntimes,
} from "../src/pluginProfiles.js";

describe("official plugin runtime ownership", () => {
  it("registers browser extension skills and workflow under the domain plugin", () => {
    const runtime = officialPluginRuntimes.find(
      (plugin) => plugin.name === "plugin-browser-extension",
    );

    expect(runtime?.skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_browser_extension_manifest",
      "review_browser_extension_permissions",
      "score_browser_extension_risk",
      "generate_browser_extension_finding",
    ]);
    expect(runtime?.workflows?.map((workflow) => workflow.name)).toEqual([
      "browser_extension_review",
    ]);
  });

  it("registers scanner normalization skills and workflow under the domain plugin", () => {
    const runtime = officialPluginRuntimes.find(
      (plugin) => plugin.name === "plugin-scanner-normalize",
    );

    expect(runtime?.skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_trufflehog_ndjson",
      "parse_sarif",
      "parse_semgrep_json",
      "parse_checkov_json",
      "parse_grype_json",
      "normalize_scanner_results",
      "dedupe_scanner_results",
      "scanner_summary",
      "merge_scanner_results",
      "review_static_analysis_results",
      "score_static_analysis_attention",
      "generate_static_analysis_triage_summary",
    ]);
    expect(runtime?.workflows?.map((workflow) => workflow.name)).toEqual([
      "static_analysis_triage",
    ]);
  });

  it("registers package skills and workflows under the domain plugin", () => {
    const runtime = officialPluginRuntimes.find(
      (plugin) => plugin.name === "plugin-packages",
    );

    expect(runtime?.skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_package_json",
      "parse_lockfiles",
      "review_package",
    ]);
    expect(runtime?.workflows?.map((workflow) => workflow.name)).toEqual([
      "package_manifest_review",
      "lockfile_review",
    ]);
  });

  it("registers certificate skills and workflow under the domain plugin", () => {
    const runtime = officialPluginRuntimes.find(
      (plugin) => plugin.name === "plugin-certificates",
    );

    expect(runtime?.skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_pem_certificate",
      "review_certificate",
    ]);
    expect(runtime?.workflows?.map((workflow) => workflow.name)).toEqual([
      "certificate_review",
    ]);
  });

  it("registers email skills under the domain plugin", () => {
    const runtime = officialPluginRuntimes.find(
      (plugin) => plugin.name === "plugin-email",
    );

    expect(runtime?.skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_email_headers",
      "review_email_header",
    ]);
    expect(runtime?.workflows).toBeUndefined();
  });

  it("registers URL triage skills under the domain plugin", () => {
    const runtime = officialPluginRuntimes.find(
      (plugin) => plugin.name === "plugin-url-triage",
    );

    expect(runtime?.skills.map((skill) => skill.metadata.name)).toEqual([
      "extract_defanged_urls",
      "parse_url",
      "review_url",
    ]);
    expect(runtime?.workflows).toBeUndefined();
  });


  it("registers SBOM skills and workflow under the domain plugin", () => {
    const runtime = officialPluginRuntimes.find(
      (plugin) => plugin.name === "plugin-sbom",
    );

    expect(runtime?.skills.map((skill) => skill.metadata.name)).toEqual([
      "parse_sbom",
      "review_sbom",
    ]);
    expect(runtime?.workflows?.map((workflow) => workflow.name)).toEqual([
      "sbom_review",
    ]);
  });

  it("includes scanner normalization in default but not minimal", () => {
    const defaultProfile = officialPluginProfiles.find(
      (profile) => profile.name === "default",
    );
    const minimalProfile = officialPluginProfiles.find(
      (profile) => profile.name === "minimal",
    );

    expect(defaultProfile?.plugins).toContain("plugin-scanner-normalize");
    expect(minimalProfile?.plugins).not.toContain("plugin-scanner-normalize");
  });


  it("includes SBOM in default but not minimal", () => {
    const defaultProfile = officialPluginProfiles.find(
      (profile) => profile.name === "default",
    );
    const minimalProfile = officialPluginProfiles.find(
      (profile) => profile.name === "minimal",
    );

    expect(defaultProfile?.plugins).toContain("plugin-sbom");
    expect(minimalProfile?.plugins).not.toContain("plugin-sbom");
  });

  it("includes packages in default but not minimal", () => {
    const defaultProfile = officialPluginProfiles.find(
      (profile) => profile.name === "default",
    );
    const minimalProfile = officialPluginProfiles.find(
      (profile) => profile.name === "minimal",
    );

    expect(defaultProfile?.plugins).toContain("plugin-packages");
    expect(minimalProfile?.plugins).not.toContain("plugin-packages");
  });

  it("includes certificates in default but not minimal", () => {
    const defaultProfile = officialPluginProfiles.find(
      (profile) => profile.name === "default",
    );
    const minimalProfile = officialPluginProfiles.find(
      (profile) => profile.name === "minimal",
    );

    expect(defaultProfile?.plugins).toContain("plugin-certificates");
    expect(minimalProfile?.plugins).not.toContain("plugin-certificates");
  });

  it("includes email in default but not minimal", () => {
    const defaultProfile = officialPluginProfiles.find(
      (profile) => profile.name === "default",
    );
    const minimalProfile = officialPluginProfiles.find(
      (profile) => profile.name === "minimal",
    );

    expect(defaultProfile?.plugins).toContain("plugin-email");
    expect(minimalProfile?.plugins).not.toContain("plugin-email");
  });

  it("includes URL triage in default but not minimal", () => {
    const defaultProfile = officialPluginProfiles.find(
      (profile) => profile.name === "default",
    );
    const minimalProfile = officialPluginProfiles.find(
      (profile) => profile.name === "minimal",
    );

    expect(defaultProfile?.plugins).toContain("plugin-url-triage");
    expect(minimalProfile?.plugins).not.toContain("plugin-url-triage");
  });

  it("includes the domain plugin in default but not minimal", () => {
    const defaultProfile = officialPluginProfiles.find(
      (profile) => profile.name === "default",
    );
    const minimalProfile = officialPluginProfiles.find(
      (profile) => profile.name === "minimal",
    );

    expect(defaultProfile?.plugins).toContain("plugin-browser-extension");
    expect(minimalProfile?.plugins).not.toContain("plugin-browser-extension");
  });
});
