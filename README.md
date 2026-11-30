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
indicators, `identity_comparisons`, `analysis_quality`, attachment metadata
findings, `checks_performed`, `checks_not_performed`, and limitations. The
model classification is separate from the overall assessment; raw model scores
are never included in public responses. A LOW assessment describes only the
checks listed in the response and is not a guarantee of safety. Overall risk
uses the model assessment, URL heuristics, and available attachment metadata;
parser-quality warnings are reported separately and do not independently
increase threat risk. The service does not log message bodies or full headers.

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
    "identity_comparisons": [
      {
        "name": "From vs Sender",
        "state": "Not present",
        "explanation": "Sender was not present in the supplied headers."
      },
      {
        "name": "From vs Reply-To",
        "state": "Not present",
        "explanation": "Reply-To was not present in the supplied headers."
      },
      {
        "name": "From vs Return-Path",
        "state": "Not present",
        "explanation": "Return-Path was not present in the supplied headers."
      }
    ],
    "received_hops": [],
    "provider_signals": {},
    "indicators": [],
    "analysis_quality": [],
    "summary": "Available internet headers were parsed. SPF/DKIM/DMARC/ARC were not independently verified unless explicitly marked as verified.",
    "limitations": []
  },
  "sender_identity": {},
  "identity_comparisons": [
    {
      "name": "From vs Sender",
      "state": "Not present",
      "explanation": "Sender was not present in the supplied headers."
    },
    {
      "name": "From vs Reply-To",
      "state": "Not present",
      "explanation": "Reply-To was not present in the supplied headers."
    },
    {
      "name": "From vs Return-Path",
      "state": "Not present",
      "explanation": "Return-Path was not present in the supplied headers."
    }
  ],
  "analysis_quality": [],
  "routing_indicators": [],
  "attachment_findings": [],
  "checks_performed": ["Message classification", "URL extraction and heuristic inspection"],
  "checks_not_performed": [
    "SPF was not independently verified: authoritative SMTP client IP, envelope MAIL FROM or HELO, and DNS evaluation inputs are unavailable.",
    "DKIM was not independently verified: the exact complete signed message, canonicalization and signature checks, and selector DNS public key are unavailable.",
    "DMARC was not independently evaluated: validated From identity, independently authenticated aligned SPF/DKIM identifiers, and applicable DNS policy are unavailable.",
    "ARC was not independently verified: the complete ordered chain, exact message data, DNS keys, and cryptographic signatures were not validated.",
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

The `identity_comparisons` section compares From with Sender, Reply-To, and
Return-Path and reports Match, Mismatch, Not present, or Not comparable. It uses
exact normalized mailbox values (case-sensitive local part and
case-insensitive IDNA-normalized domain), not organizational-domain inference.
A mismatch is a review indicator, not proof of phishing. Recipient addresses
are omitted from responses and are not displayed in the taskpane. Parser and
coverage warnings are returned in `analysis_quality`, separate from
threat-related header indicators. When those warnings limit interpretation, the
overall summary qualifies the assessment and points readers to the warnings.

No real captured message headers or `.eml` fixtures were present when this
configuration was reviewed. The `mx.example` values in examples are
illustrative only; no provider authserv-id is assumed or trusted by default.
Obtain the exact authserv-id from a message delivered through the target
deployment, confirm the provider's handling of attacker-supplied
Authentication-Results fields and the API's trust boundary, then configure:

```text
TRUSTED_AUTH_SERVERS=<exact-confirmed-authserv-id>
AUTH_RESULTS_PROVENANCE_ESTABLISHED=true
TRUSTED_RECEIVING_HOPS=<exact-confirmed-receiving-by-hosts>
RECEIVED_HOPS_PROVENANCE_ESTABLISHED=true
```

Leave the provenance flag unset/false and trusted lists empty until both the
identifier and boundary are confirmed. A configured exact ID by itself is not
proof that the report is genuine. Microsoft provider fields require a separate
operator-established boundary using
`MICROSOFT_HEADERS_PROVENANCE_ESTABLISHED=true`.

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
`TRUSTED_RECEIVING_HOPS`; a hop is labeled trusted only when
`RECEIVED_HOPS_PROVENANCE_ESTABLISHED=true` also confirms that the configured
mail boundary adds and preserves those fields.

Provider-specific Microsoft fields remain untrusted unless the deployment
operator sets `MICROSOFT_HEADERS_PROVENANCE_ESTABLISHED=true` for a verified
mail-handling environment with the same trusted API and message provenance
controls. Never set provenance flags based only on an authserv-id or a header
value.

The Outlook client supplies internet headers through Office.js and supplies
body text separately; it does not supply the exact complete signed MIME bytes
needed for DKIM/ARC cryptographic validation. The service parses and reports
header claims. SPF, DKIM, DMARC, and ARC are not independently verified by this
implementation; each response gives the specific missing inputs. Received
fields are parsed into separate from, by, with, id, for-presence, and date
components. Candidate IP addresses are taken only from from/by address
positions or explicit address literals and validated with Python's standard
IP parser; values in the Received id component are identifiers, never IP
candidates. Received fields remain untrusted routing claims, not proof of
sender identity. Recipient header values and raw Received lines are omitted
from API responses.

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
structures. It compares normalized full domains, not organizational domains;
does not use a public-suffix database or a Unicode-confusable algorithm; does
not fetch DNS keys/policies; and does not scan attachment contents or check
URL reputation. It is not RFC certified.
