import { exportJsonSkill } from "./exportJson.js";
import { exportMarkdownSkill } from "./exportMarkdown.js";
import { generateFindingSkill } from "./generateFinding.js";
import { generateStaticAnalysisTriageSummarySkill } from "./generateStaticAnalysisTriageSummary.js";

export {
  exportJson,
  exportJsonSkill,
} from "./exportJson.js";
export type { JsonExportOutput } from "./exportJson.js";
export { markdownEscape } from "./safeOutput.js";
export {
  exportMarkdown,
  exportMarkdownSkill,
} from "./exportMarkdown.js";
export type { MarkdownExportOutput } from "./exportMarkdown.js";
export {
  generateFinding,
  generateFindingSkill,
} from "./generateFinding.js";
export type { GenericFindingOutput } from "./generateFinding.js";
export {
  generateStaticAnalysisTriageSummary,
  generateStaticAnalysisTriageSummarySkill,
} from "./generateStaticAnalysisTriageSummary.js";
export type {
  StaticAnalysisScoreForSummary,
  StaticAnalysisTriageSummaryOutput,
} from "./generateStaticAnalysisTriageSummary.js";

export const skills = [
  generateStaticAnalysisTriageSummarySkill,
  generateFindingSkill,
  exportMarkdownSkill,
  exportJsonSkill,
] as const;
