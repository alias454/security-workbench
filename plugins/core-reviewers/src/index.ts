import { reviewJwtSkill } from "./reviewJwt.js";
import { reviewSecurityHeadersSkill } from "./reviewSecurityHeaders.js";

export { reviewJwt, reviewJwtSkill } from "./reviewJwt.js";
export { reviewSecurityHeaders, reviewSecurityHeadersSkill } from "./reviewSecurityHeaders.js";
export type { JwtReviewOutput } from "./reviewJwt.js";
export type { SecurityHeaderCookieObservation, SecurityHeadersReviewOutput } from "./reviewSecurityHeaders.js";

export const skills = [
  reviewJwtSkill,
  reviewSecurityHeadersSkill,
] as const;
