import type { WorkflowDefinition } from "@security-workbench/schemas";

export const browserExtensionReviewWorkflow: WorkflowDefinition = {
  name: "browser_extension_review",
  version: "0.1.0",
  description: "Parse, review, score, and generate a draft finding for a browser extension manifest.",
  discovery: {
    summary: "Review browser extension permissions.",
    about: "Runs the local browser extension manifest review chain and produces a draft permission finding.",
    use_cases: [
      "You have a browser extension manifest and want a local permission review.",
      "You want parser, reviewer, score, and finding output from one command.",
    ],
    inputs: ["Browser extension manifest JSON."],
    output: "Draft browser extension finding, Markdown summary, display model, and complete JSON run output.",
    limits: [
      "Does not install or execute the extension.",
      "Does not retrieve extension store metadata.",
      "Does not determine whether the extension is malicious.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_browser_extension_manifest",
    },
    {
      id: "review",
      skill: "review_browser_extension_permissions",
      input_from: "parse",
    },
    {
      id: "score",
      skill: "score_browser_extension_risk",
      input_from: "review",
    },
    {
      id: "finding",
      skill: "generate_browser_extension_finding",
      input_from: "score",
    },
  ],
};

export const staticAnalysisTriageWorkflow: WorkflowDefinition = {
  name: "static_analysis_triage",
  version: "0.1.0",
  description: "Parse SARIF, review scanner results, score review attention, and generate a triage summary.",
  discovery: {
    summary: "Triage SARIF static-analysis results.",
    about: "Runs the local SARIF triage chain and produces deterministic review-attention output.",
    use_cases: [
      "You have SARIF output and want a compact local triage summary.",
      "You want parser, reviewer, score, and finding output from one command.",
    ],
    inputs: ["SARIF JSON."],
    output: "Static-analysis triage summary, display model, and complete JSON run output.",
    limits: [
      "Does not inspect source code beyond SARIF-provided locations.",
      "Does not prove exploitability.",
      "Does not replace human review.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_sarif",
    },
    {
      id: "review",
      skill: "review_static_analysis_results",
      input_from: "parse",
    },
    {
      id: "score",
      skill: "score_static_analysis_attention",
      input_from: "review",
    },
    {
      id: "summary",
      skill: "generate_static_analysis_triage_summary",
      input_from: "score",
    },
  ],
};

export const certificateReviewWorkflow: WorkflowDefinition = {
  name: "certificate_review",
  version: "0.1.0",
  description: "Parse a PEM certificate artifact and review observed certificate metadata.",
  discovery: {
    summary: "Review PEM certificate metadata.",
    about: "Parses PEM certificate blocks and reviews local certificate metadata signals.",
    use_cases: ["You have PEM certificate text and want local metadata review signals."],
    inputs: ["PEM CERTIFICATE text."],
    output: "Certificate review display model and complete JSON run output.",
    limits: [
      "Does not validate trust chains.",
      "Does not check revocation.",
      "Does not perform network lookups.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_pem_certificate",
    },
    {
      id: "review",
      skill: "review_certificate",
      input_from: "parse",
    },
  ],
};

export const jwtReviewWorkflow: WorkflowDefinition = {
  name: "jwt_review",
  version: "0.1.0",
  description: "Parse a JWT and review observed header, claim, and signature metadata.",
  discovery: {
    summary: "Review JWT header and claim signals.",
    about: "Parses a JWT and reviews deterministic local signals from the header and payload.",
    use_cases: ["You have a JWT and want local header and claim review signals."],
    inputs: ["JWT text."],
    output: "JWT review display model and complete JSON run output.",
    limits: [
      "Does not verify signatures.",
      "Does not validate issuer or audience.",
      "Does not retrieve JWKS.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_jwt",
    },
    {
      id: "review",
      skill: "review_jwt",
      input_from: "parse",
    },
  ],
};

export const sbomReviewWorkflow: WorkflowDefinition = {
  name: "sbom_review",
  version: "0.1.0",
  description: "Parse a CycloneDX or SPDX SBOM and review observed inventory quality.",
  discovery: {
    summary: "Review SBOM inventory quality.",
    about: "Parses CycloneDX or SPDX SBOM JSON and reviews local inventory-quality signals.",
    use_cases: ["You have an SBOM and want local inventory-quality review signals."],
    inputs: ["CycloneDX or SPDX SBOM JSON."],
    output: "SBOM review display model and complete JSON run output.",
    limits: [
      "Does not perform vulnerability lookup.",
      "Does not verify package provenance.",
      "Does not determine exploitability.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_sbom",
    },
    {
      id: "review",
      skill: "review_sbom",
      input_from: "parse",
    },
  ],
};

export const packageManifestReviewWorkflow: WorkflowDefinition = {
  name: "package_manifest_review",
  version: "0.1.0",
  description: "Parse a package.json manifest and review observed package metadata.",
  discovery: {
    summary: "Review package.json metadata.",
    about: "Parses a package.json manifest and reviews local package metadata and install-surface signals.",
    use_cases: ["You have package.json content and want local package review signals."],
    inputs: ["package.json text."],
    output: "Package review display model and complete JSON run output.",
    limits: [
      "Does not install packages.",
      "Does not query registries.",
      "Does not perform vulnerability lookup.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_package_json",
    },
    {
      id: "review",
      skill: "review_package",
      input_from: "parse",
    },
  ],
};

export const lockfileReviewWorkflow: WorkflowDefinition = {
  name: "lockfile_review",
  version: "0.1.0",
  description: "Parse a package lockfile and review observed lockfile inventory metadata.",
  discovery: {
    summary: "Review package lockfile metadata.",
    about: "Parses npm, pnpm, or Yarn lockfile content and reviews local package inventory signals.",
    use_cases: ["You have lockfile content and want local package inventory review signals."],
    inputs: ["package-lock.json, pnpm-lock.yaml, or yarn.lock text."],
    output: "Package review display model and complete JSON run output.",
    limits: [
      "Does not install packages.",
      "Does not query registries.",
      "Does not perform vulnerability lookup.",
    ],
  },
  steps: [
    {
      id: "parse",
      skill: "parse_lockfiles",
    },
    {
      id: "review",
      skill: "review_package",
      input_from: "parse",
    },
  ],
};

export const workflows = [
  browserExtensionReviewWorkflow,
  staticAnalysisTriageWorkflow,
  certificateReviewWorkflow,
  jwtReviewWorkflow,
  sbomReviewWorkflow,
  packageManifestReviewWorkflow,
  lockfileReviewWorkflow,
] as const;
