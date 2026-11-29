# PhishTriage API

This repository is the canonical backend for the Outlook add-in. Start it from
the repository root with:

```powershell
python -m pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

The existing model and vectorizer remain at
`models/phase2_ml_baselines/`. They are loaded once during application startup.
`GET /health` reports `model_loaded` and a healthy/degraded state without
returning artifact paths or model implementation details.

## API

### Combined email analysis

`POST /api/v1/analyze/email`

```json
{
  "subject": "Invoice notice",
  "body": "Please review https://example.com",
  "sender": "sender@example.com",
  "headers": "From: sender@example.com\r\nAuthentication-Results: mx.example; spf=pass",
  "attachments": [
    {"name": "invoice.pdf", "content_type": "application/pdf", "size": 2048}
  ]
}
```

The response contains `status`, `verdict`, `risk_level`, `summary`,
`ml_classification`, `url_analysis`, `header_analysis`, sender/routing
indicators, attachment metadata findings, `checks_performed`,
`checks_not_performed`, and limitations. The model classification is separate
from the overall assessment; raw model scores are never included in public
responses. A LOW assessment describes only the checks listed in the response
and is not a guarantee of safety. The service does not log message bodies or
full headers.

Example response:

```json
{
  "status": "completed",
  "verdict": "review",
  "risk_level": "MEDIUM",
  "summary": "Overall assessment: review recommended based on the available URL and attachment-metadata indicators. Attachment contents were not scanned.",
  "ml_classification": {"status": "completed", "prediction": "BENIGN"},
  "url_analysis": {
    "url_count": 1,
    "overall_risk": "LOW",
    "urls": [{"url": "https://example.com", "domain": "example.com", "risk": "LOW", "reasons": []}]
  },
  "header_analysis": {
    "status": "completed",
    "authentication_results": [],
    "spf": {"status": "untrusted_report", "result": "pass", "independently_verified": false},
    "dkim": {"status": "not_available", "independently_verified": false},
    "dmarc": {"status": "not_available", "result": "missing", "independently_verified": false},
    "arc": {"present": false, "status": "not_available"},
    "normalized_identity": {},
    "received_hops": [],
    "provider_signals": {},
    "indicators": [],
    "summary": "Header claims are parsed with trust labels; no authentication protocol was independently verified.",
    "limitations": []
  },
  "sender_identity": {},
  "routing_indicators": [],
  "attachment_findings": [],
  "checks_performed": ["Message classification", "URL extraction and heuristic inspection"],
  "checks_not_performed": [
    "SPF, DKIM, DMARC, and ARC were not independently verified.",
    "URL reputation and destination content were not checked.",
    "Attachment contents were not downloaded or scanned."
  ],
  "limitations": ["SPF, DKIM, DMARC, and ARC were not independently verified."]
}
```

Authentication-Results fields are parsed as an authserv-id followed by
independent method/result clauses. Comments, quoted values, folded fields, and
duplicate fields are handled without treating a method clause (such as
`spf=pass`) as the authserv-id. Missing or malformed authserv-ids are labeled
unknown; a valid but unconfigured service is an untrusted report. Trusted
receiver reports still are not independent protocol verification. Attachment
findings describe metadata only and never mean that an attachment was clean or
scanned. No-links-found results do not assess attachments or overall safety.

### Header-only analysis

`POST /api/v1/analyze/headers`

```json
{"headers": "Authentication-Results: untrusted.example; spf=pass"}
```

Authentication-Results are marked `trusted_report` only when the exact
authserv-id is in `TRUSTED_AUTH_SERVERS` and the operator has set
`AUTH_RESULTS_PROVENANCE_ESTABLISHED=true` after establishing the receiving
service's trust boundary. Set that flag only if the receiver strips or rejects
attacker-supplied Authentication-Results fields using its own authserv-id
before adding its result, the message path preserves this boundary, and API
access is restricted to that verified flow. CORS is not authentication; do
not enable this flag on an internet-facing, unauthenticated API. The client
cannot assert provenance. Without both conditions, a reported pass remains
`untrusted_report`. Configure trusted Received `by` hosts using
`TRUSTED_RECEIVING_HOPS`.

Provider-specific Microsoft fields remain untrusted unless the deployment
operator sets `MICROSOFT_HEADERS_PROVENANCE_ESTABLISHED=true` for a verified
mail-handling environment with the same trusted API and message provenance
controls. Never set provenance flags based only on an authserv-id or a header
value.

Set `CORS_ORIGINS` to a comma-separated list of exact HTTPS taskpane origins.
The default allows only localhost development origins; production must
explicitly configure the hosted add-in origin. Wildcard origins are not used.
`PHISHTRIAGE_MODEL_DIR` may override the default artifact directory.

## Compatibility routes

`POST /predict` and `POST /predict-text` remain thin compatibility wrappers
over the shared inference and URL-analysis services. They do not return model
names or raw decision scores. New clients should use the versioned combined
endpoint.

## Tests

```powershell
python -m pytest -q
```

Tests use synthetic headers and the existing model artifacts for API contract
checks. They cover exact authserv-id matching, independent SPF/DKIM/DMARC
clauses, malformed and untrusted reports, comments/quoted/folded/duplicate
fields, SPF result states, conflicting/multiple DKIM results, ARC parsing
without validation, identity/routing indicators, Microsoft fields,
malformed/oversized/missing headers, model-artifact failures, compatibility
routes, combined output, and risk/attachment limitations.

The implementation parses selected RFC 5322/8601/7208/6376/9989/8617
structures. It does not independently verify SPF, DKIM, DMARC, or ARC; does not
fetch DNS keys/policies; does not use a public-suffix database; and does not
scan attachment contents or check URL reputation. It is not RFC certified.
