import { parseEmailHeadersSkill } from "./parseEmailHeaders.js";
import { reviewEmailHeaderSkill } from "./reviewEmailHeader.js";

export { parseEmailHeadersSkill } from "./parseEmailHeaders.js";
export type {
  ParsedEmailHeader,
  ParseEmailHeadersOutput,
} from "./parseEmailHeaders.js";
export { reviewEmailHeader, reviewEmailHeaderSkill } from "./reviewEmailHeader.js";
export type {
  EmailAuthenticationResultObservation,
  EmailHeaderReviewOutput,
} from "./reviewEmailHeader.js";

export const skills = [
  parseEmailHeadersSkill,
  reviewEmailHeaderSkill,
] as const;
