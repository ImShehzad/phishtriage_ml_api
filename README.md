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
returning artifact paths or model implementation details. It also reports
whether ClamAV is configured and whether the daemon answered a live `PING`
probe; scanner host, port, and credentials are never returned.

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

### Attachment content analysis

`POST /api/v1/analyze/attachments` accepts `multipart/form-data` with one or
more repeated `files` fields and an `external_provider_consent` field. The
taskpane calls this endpoint only after the user checks the attachment-content
consent box. Its separate `Authorization: Bearer ...` token is required; the
endpoint returns `503` until `ATTACHMENT_ANALYSIS_TOKEN` is configured and
returns `401` for missing or incorrect tokens. Use a randomly generated token
of at least 32 characters, store it only in backend environment configuration,
and share it with users through an approved secure channel. It is entered into
the taskpane at runtime and is not included in the add-in bundle or persisted
by the application. CORS is not authentication.

The response contains one result per uploaded file, including the sanitized
filename, size, declared MIME type, signature-detected type, SHA-256,
`scan_status`, verdict, scanner, scan time, findings, limitations, and
`sent_to_external_provider`. A verdict of `no_known_threat_detected` is not a
guarantee that a file is safe. Without a configured scanner the result is
`not_scanned` / `unknown` unless static checks found a reason for review;
hashing and file-type detection alone never produce a clean verdict.
`scan_status` is `scanned`, `scan_failed`, `not_scanned`, or `unsupported`.
`verdict` is `no_known_threat_detected` (the scanner found no known threat),
`suspicious` (static indicators or a scanner review result), `malicious`, or
`unknown`. Scanner errors, malformed scanner responses, and timeouts never
produce a clean verdict. Malformed files can still be submitted to ClamAV; a
static malformed-file finding keeps an otherwise clean scan result suspicious.

The combined email response includes `attachment_analysis_capabilities` so
the taskpane can show whether uploads are enabled, which scanner is
configured, whether it is external, and the active count/size limits. File
content results are returned only by the multipart endpoint; they do not
replace or rerun header, URL, or model analysis.

By default no antivirus scanner is configured. The existing adapter uses the
maintained ClamAV engine's `clamd` daemon over its TCP `INSTREAM` protocol; a
Python package alone is not the engine and is not installed for scanning.
For local development, start the official ClamAV container image:

```powershell
docker compose -f compose.clamav.yaml up -d
docker compose -f compose.clamav.yaml ps
$env:CLAMAV_HOST = "127.0.0.1"
$env:CLAMAV_PORT = "3310"
$env:CLAMAV_TIMEOUT_SECONDS = "15"
$env:CLAMAV_HEALTH_TIMEOUT_SECONDS = "2"
uvicorn app.main:app --host 0.0.0.0 --port 8000
Invoke-RestMethod http://localhost:8000/health
```

The Compose service binds port 3310 only to loopback and has a `clamdscan`
health check. Wait for its health check to pass and confirm the API response
has `scanner_configured: true` and `scanner_available: true` before describing
malware scanning as enabled. A false `scanner_available` means uploads may
still return static metadata findings, but no file is reported clean.

For the currently hosted API, deploy `clamav/clamav:stable` as a private
ClamAV Docker service in the same private network/region as the API (for
example, a Render private service). Do not publish port 3310 publicly. Set
`CLAMAV_HOST` to that service's private hostname and `CLAMAV_PORT=3310` in the
backend's server-side environment configuration; set the timeout variables
below as needed, then verify the live `/health` response. The repository has
no deployment manifest or access to the hosted service's environment, so
adding this local Compose service does not deploy or enable scanning remotely.

Do not expose `clamd` to the public internet. If the configured scanner is
outside the backend's trusted environment, also set
`ATTACHMENT_SCANNER_IS_EXTERNAL=true`; the taskpane then requires a separate
external-scanner consent and each result records whether bytes were submitted.
External submission is otherwise disabled. The user must consent before the
backend sends file contents to that scanner. The backend does not submit
attachments to VirusTotal, MalwareBazaar, or another external service.

Configurable defaults and limits:

| Setting | Default | Purpose |
| --- | ---: | --- |
| `ATTACHMENT_ANALYSIS_TOKEN` | unset (uploads disabled) | Bearer credential; minimum 32 characters |
| `ATTACHMENT_MAX_FILES` | 10 | Files per multipart request |
| `ATTACHMENT_MAX_FILE_BYTES` | 10 MiB | Maximum individual file size |
| `ATTACHMENT_MAX_REQUEST_BYTES` | 24 MiB | Entire HTTP request body, including multipart framing |
| `ATTACHMENT_REQUEST_TIMEOUT_SECONDS` | 45 | Total upload and analysis request time |
| `ATTACHMENT_RATE_LIMIT_COUNT` | 10 | Authenticated upload requests per client IP |
| `ATTACHMENT_RATE_LIMIT_WINDOW_SECONDS` | 60 | In-process rate-limit window |
| `CLAMAV_HOST` | unset | ClamAV service hostname; unset means scanner unavailable |
| `CLAMAV_PORT` | 3310 | ClamAV `clamd` TCP port |
| `CLAMAV_TIMEOUT_SECONDS` | 15 | Overall per-file scanner socket-operation deadline |
| `CLAMAV_HEALTH_TIMEOUT_SECONDS` | 2 | ClamAV `PING` probe timeout |
| `ATTACHMENT_SCANNER_IS_EXTERNAL` | false | Require explicit external-scanner consent |
| `ATTACHMENT_ARCHIVE_MAX_FILES` | 100 | Nested ZIP entries inspected |
| `ATTACHMENT_ARCHIVE_MAX_EXPANDED_BYTES` | 50,000,000 | Maximum expanded ZIP content inspected |
| `ATTACHMENT_ARCHIVE_MAX_DEPTH` | 3 | Maximum nested ZIP depth |
| `ATTACHMENT_ARCHIVE_TIMEOUT_SECONDS` | 3 | Static archive-inspection time limit |

The rate limiter is process-local; multi-worker or multi-instance production
deployments must also enforce a shared per-user/IP limit at their authenticated
gateway. Multipart parsing can spool uploads to request-scoped temporary files;
the API closes the form and those files on normal completion, errors, request
timeouts, and cancellation (the multipart parser also closes partial files if
parsing itself fails). The handler reads each file into memory, performs
bounded static checks, and streams it to `clamd` without creating a separate
application staging file. The ASGI form's spool is removed by closing its
temporary file; a cancelled `asyncio.to_thread` scan can continue holding its
in-memory bytes until the bounded ClamAV operation exits. This application
does not persist attachment bytes in a database or permanent application
storage and does not log file contents. ClamAV may use engine-managed
temporary storage; OS temporary storage, memory, swap, backups, and
infrastructure snapshots remain subject to operator controls. Ordinary
temporary-file cleanup is not secure erasure.

The Outlook client uses `getAttachmentContentAsync` only when Office.js reports
Mailbox requirement set 1.8 and the method is available. The add-in manifest
retains its lower minimum so older clients can still run email/header analysis;
on those clients, content retrieval is explicitly unsupported. Base64, EML,
and iCalendar content are handled as file bytes/text. A returned URL or cloud
attachment is never fetched by the backend and is labeled not scanned.
Retrieval errors and unsupported formats are shown per file without clearing
the existing email, URL, model, or header results.

Signature/type checks, SHA-256, executable/script indicators, Office macro and
active-content names, PDF active-content markers, and bounded nested ZIP
inspection are static checks, not malware verdicts. ZIP entries are inspected
in memory without extracting to a path; nested count, expanded bytes, depth,
and time are capped. Other archive formats may be scanned by configured
ClamAV, but their nested contents are not statically inspected here. Files are
never executed.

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
explicitly configure the hosted add-in origin. CORS allows `Authorization`
and `Content-Type` for the protected multipart route and email JSON route;
wildcard origins are not used.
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

Tests use synthetic headers, synthetic files, mocked scanner results, and the
existing model artifacts for API contract checks. They cover upload
authentication, file/count/request limits, filename sanitation, SHA-256,
type/MIME mismatches, scanner outcomes and health probes, external-consent
gating, multipart spool cleanup on success/failure/timeout/cancellation and
unexpected exceptions, malformed archives, and nested archive limits. They
also cover exact authserv-id
matching, independent SPF/DKIM/DMARC
clauses, malformed and untrusted reports, comments/quoted/folded/duplicate
fields, SPF result states, conflicting/multiple DKIM results, ARC parsing
without validation, identity/routing indicators, Microsoft fields,
malformed/oversized/missing headers, model-artifact failures, compatibility
routes, combined output, and risk/attachment limitations.

The implementation parses selected RFC 5322/8601/7208/6376/9989/8617
structures. It compares normalized full domains, not organizational domains;
does not use a public-suffix database or a Unicode-confusable algorithm; does
not fetch DNS keys/policies; does not statically inspect nested RAR, 7z, TAR,
or GZIP contents; and does not check URL reputation. ClamAV is optional and
must be configured by the deployment operator. A scanner result is limited to
that provider's detection at scan time. Header parsing is not RFC certified.
