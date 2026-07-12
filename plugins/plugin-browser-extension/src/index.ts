import { generateBrowserExtensionFindingSkill } from "./generateBrowserExtensionFinding.js";
import { parseBrowserExtensionManifest } from "./parseBrowserExtensionManifest.js";
import { reviewBrowserExtensionPermissionsSkill } from "./reviewBrowserExtensionPermissions.js";
import { scoreBrowserExtensionRiskSkill } from "./scoreBrowserExtensionRisk.js";
import { browserExtensionReviewWorkflow } from "./browserExtensionReviewWorkflow.js";

export { browserExtensionReviewWorkflow } from "./browserExtensionReviewWorkflow.js";
export { parseBrowserExtensionManifest } from "./parseBrowserExtensionManifest.js";
export {
  reviewBrowserExtensionPermissions,
  reviewBrowserExtensionPermissionsSkill,
} from "./reviewBrowserExtensionPermissions.js";
export type {
  BrowserExtensionPermissionReviewEvidence,
  BrowserExtensionPermissionReviewOutput,
  BrowserExtensionPermissionReviewSignal,
  ParsedBrowserExtensionManifestForReview,
} from "./reviewBrowserExtensionPermissions.js";
export {
  scoreBrowserExtensionRisk,
  scoreBrowserExtensionRiskSkill,
} from "./scoreBrowserExtensionRisk.js";
export type {
  BrowserExtensionRiskContribution,
  BrowserExtensionRiskScoreOutput,
  ParsedBrowserExtensionPermissionReviewForScoring,
} from "./scoreBrowserExtensionRisk.js";
export {
  generateBrowserExtensionFinding,
  generateBrowserExtensionFindingSkill,
} from "./generateBrowserExtensionFinding.js";
export type {
  BrowserExtensionFindingOutput,
  BrowserExtensionScoreForFinding,
} from "./generateBrowserExtensionFinding.js";

export const skills = [
  parseBrowserExtensionManifest,
  reviewBrowserExtensionPermissionsSkill,
  scoreBrowserExtensionRiskSkill,
  generateBrowserExtensionFindingSkill,
] as const;

export const workflows = [browserExtensionReviewWorkflow] as const;
