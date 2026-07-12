import { scoreStaticAnalysisAttentionSkill } from "./scoreStaticAnalysisAttention.js";

export {
  scoreStaticAnalysisAttention,
  scoreStaticAnalysisAttentionSkill,
} from "./scoreStaticAnalysisAttention.js";
export type {
  StaticAnalysisAttentionContribution,
  StaticAnalysisAttentionScoreOutput,
} from "./scoreStaticAnalysisAttention.js";

export const skills = [scoreStaticAnalysisAttentionSkill] as const;
