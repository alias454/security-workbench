# JWT review

Use this when you have a JWT and want local header, claim, and signature-shape review.

## Command

```bash
security-workbench workflows run jwt_review \
  --input-file fixtures/jwt/alg-none.jwt \
  --format pretty
```

## Review the output

Look at:

```text
JWT Review
Algorithm
Signature present
Signature verified
Registered claims present
Registered claims missing
Signals
Warnings
Limitations
```

## Export JSON

```bash
security-workbench workflows run jwt_review \
  --input-file fixtures/jwt/alg-none.jwt \
  --format json
```

## Limits

This does not verify signatures, validate issuer or audience trust, fetch JWKS, check revocation, introspect the token, or determine whether any service accepted it.

## Debug chain

```bash
security-workbench skills run parse_jwt \
  --input-file fixtures/jwt/alg-none.jwt \
  > /tmp/sw-jwt.parsed.json

security-workbench skills run review_jwt \
  --input-file /tmp/sw-jwt.parsed.json \
  --format pretty
```
