# Security headers review

Use this when you have HTTP response headers and want local browser security-header and cookie-attribute review.

There is no registered security-header workflow yet, so use the manual chain.

## Command

```bash
security-workbench skills run parse_http_headers \
  --input-file fixtures/http-headers/security-headers.txt \
  > /tmp/sw-http-headers.parsed.json

security-workbench skills run review_security_headers \
  --input-file /tmp/sw-http-headers.parsed.json \
  --format pretty
```

## Review the output

Look at:

```text
Status/header counts
Duplicate headers
Content-Security-Policy observations
Strict-Transport-Security observations
Frame protection
Cookie Secure/HttpOnly/SameSite observations
Signals
Evidence
Limitations
```

## Limits

This does not make HTTP requests, validate live endpoint state, test browser behavior, check TLS/DNS/redirects, score risk, or decide whether an endpoint is compliant.
