# Certificate review

Use this when you have a PEM certificate and want local certificate metadata review. The `plugin-certificates` package owns both skills and the registered workflow.

## Command

```bash
security-workbench workflows run certificate_review \
  --input-file fixtures/certificates/example-cert.pem \
  --format pretty
```

## Review the output

Look at:

```text
Certificate Review
Reviewed certificate count
Subjects
Issuers
Subject alternative names
Public key metadata
Signals
Evidence
Limitations
```

## Export JSON

```bash
security-workbench workflows run certificate_review \
  --input-file fixtures/certificates/example-cert.pem \
  --format json
```

## Limits

This does not validate certificate chains, perform hostname matching, check revocation, query certificate transparency logs, inspect live deployment state, or claim trustworthiness.

## Debug chain

```bash
security-workbench skills run parse_pem_certificate \
  --input-file fixtures/certificates/example-cert.pem \
  > /tmp/sw-certificate.parsed.json

security-workbench skills run review_certificate \
  --input-file /tmp/sw-certificate.parsed.json \
  --format pretty
```
