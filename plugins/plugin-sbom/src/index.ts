import { parseSbomSkill } from "./parseSbom.js";
import { reviewSbomSkill } from "./reviewSbom.js";
import { sbomReviewWorkflow } from "./sbomReviewWorkflow.js";

export { parseSbom, parseSbomSkill } from "./parseSbom.js";
export type {
  ParseSbomOutput,
  SbomComponentObservation,
  SbomExternalReferenceObservation,
  SbomFormat,
} from "./parseSbom.js";
export { reviewSbom, reviewSbomSkill } from "./reviewSbom.js";
export type {
  SbomReviewComponentObservation,
  SbomReviewOutput,
} from "./reviewSbom.js";
export { sbomReviewWorkflow } from "./sbomReviewWorkflow.js";

export const skills = [parseSbomSkill, reviewSbomSkill] as const;
export const workflows = [sbomReviewWorkflow] as const;
