import { reviewJwtSkill } from "./reviewJwt.js";
import { reviewSbomSkill } from "./reviewSbom.js";
import { reviewSecurityHeadersSkill } from "./reviewSecurityHeaders.js";

export { reviewJwt, reviewJwtSkill } from "./reviewJwt.js";
export { reviewSbom, reviewSbomSkill } from "./reviewSbom.js";
export { reviewSecurityHeaders, reviewSecurityHeadersSkill } from "./reviewSecurityHeaders.js";
export type { JwtReviewOutput } from "./reviewJwt.js";
export type { SecurityHeaderCookieObservation, SecurityHeadersReviewOutput } from "./reviewSecurityHeaders.js";
export type { SbomReviewComponentObservation, SbomReviewOutput } from "./reviewSbom.js";

export const skills = [
  reviewJwtSkill,
  reviewSbomSkill,
  reviewSecurityHeadersSkill,
] as const;
