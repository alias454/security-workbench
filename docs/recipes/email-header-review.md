# Email header review

Use this when you have raw email headers and want local routing, authentication-result, and identity-mismatch review.

`plugin-email` owns the email-header parser and reviewer. There is no registered email-header workflow yet, so use the manual chain.

## Command

```bash
security-workbench skills run parse_email_headers \
  --input-file fixtures/email/auth-results-headers.txt \
  > /tmp/sw-email.parsed.json

security-workbench skills run review_email_header \
  --input-file /tmp/sw-email.parsed.json \
  --format pretty
```

## Review the output

Look at:

```text
Header counts
From/Return-Path/Reply-To observations
Received chain observations
Authentication-Results observations
SPF/DKIM/DMARC signals
Evidence
Limitations
```

## Limits

This does not query DNS, validate SPF/DKIM/DMARC live records, inspect message body content, check reputation, or decide whether a message is phishing.
