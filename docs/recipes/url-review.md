# URL review

Use this when you have defanged URLs or suspicious URL text and want local URL-structure review.

`plugin-url-triage` owns the URL-specific skills. There is no registered URL workflow yet, so use the manual chain with shared indicator normalization from `core-utilities`.

## Command

```bash
security-workbench skills run normalize_indicators \
  --input-file fixtures/iocs/defanged-indicators.txt \
  > /tmp/sw-url.indicators.json

security-workbench skills run extract_defanged_urls \
  --input-file /tmp/sw-url.indicators.json \
  > /tmp/sw-url.extracted.json

security-workbench skills run review_url \
  --input-file /tmp/sw-url.extracted.json \
  --format pretty
```

## Review the output

Look at:

```text
Reviewed URL count
Plain HTTP observations
Userinfo observations
IP-literal host observations
Non-default port observations
Redirect-like parameters
Signals
Evidence
Limitations
```

## Limits

This does not fetch URLs, follow redirects, perform DNS lookup, inspect page content, query reputation feeds, detect typosquatting, or decide whether a URL is phishing or malicious.
