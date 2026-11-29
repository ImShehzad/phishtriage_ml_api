import ipaddress
import re
from collections import Counter
from email.utils import parseaddr, parsedate_to_datetime
from typing import Any

from app.core.config import Settings
from app.schemas.analysis import (
    ARCAnalysis,
    AuthenticationResult,
    DKIMAnalysis,
    DKIMSignature,
    DMARCAnalysis,
    HeaderAnalysis,
    Indicator,
    ReportedMethod,
    SPFAnalysis,
)


MAX_HEADER_BYTES = 262_144
MAX_HEADER_FIELDS = 500
AUTH_METHOD_RE = re.compile(
    r"^\s*([A-Za-z][A-Za-z0-9_-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)?)"
    r"\s*=\s*([A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*)\b(.*)$",
    re.IGNORECASE,
)
AUTH_CLAUSE_TAIL_RE = re.compile(
    r"(?:\s+[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z][A-Za-z0-9_-]*)*\s*=\s*"
    r"(?:\"(?:\\.|[^\"\\])*\"|[^\s;()]+))*\s*",
    re.IGNORECASE,
)
PROPERTY_RE = re.compile(
    r"\b((?:smtp|header|policy)\.[A-Za-z][A-Za-z0-9_-]*)\s*=\s*"
    r"(?:\"((?:\\.|[^\"\\])*)\"|([^\s;()]+))",
    re.IGNORECASE,
)
ALLOWED_AUTH_PROPERTIES = {
    "smtp.mailfrom",
    "smtp.helo",
    "header.from",
    "header.d",
    "header.i",
    "header.s",
    "header.a",
    "policy.dmarc",
}
AUTH_SERV_ID_RE = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?"
    r"|\[(?:IPv6:)?[0-9A-Fa-f:.]+\]",
    re.IGNORECASE,
)
RECEIVED_IP_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\d{1,3}\.){3}\d{1,3}|"
    r"(?<![A-Za-z0-9])(?:[0-9A-Fa-f]*:){2,}[0-9A-Fa-f:.]*"
)
SINGLETON_HEADERS = {"from", "sender", "reply-to", "return-path", "date", "message-id"}
KNOWN_AUTH_RESULTS = {
    "pass", "fail", "softfail", "neutral", "none", "temperror", "permerror",
    "policy", "bestguesspass", "unknown", "discard", "no_message", "nxdomain",
}
DKIM_TAGS = {"v", "a", "c", "d", "s", "t", "x", "h", "bh", "b", "i"}
MICROSOFT_HEADERS = {
    "x-ms-exchange-organization-scl": "SCL",
    "x-ms-exchange-organization-pcl": "PCL",
    "x-ms-exchange-organization-catalog": "CAT",
    "x-ms-exchange-organization-sfv": "SFV",
    "x-ms-exchange-organization-ipv": "IPV",
    "x-ms-exchange-organization-cip": "CIP",
    "x-ms-exchange-organization-network-message-id": "network_message_id",
    "x-ms-exchange-organization-originalclientipaddress": "original_client_ip",
}


def unfold_headers(raw: str) -> tuple[list[tuple[str, str]], bool]:
    text = raw or ""
    encoded = text.encode("utf-8", "replace")
    limited = len(encoded) > MAX_HEADER_BYTES
    if limited:
        text = encoded[:MAX_HEADER_BYTES].decode("utf-8", "replace")

    fields: list[tuple[str, str]] = []
    current_name: str | None = None
    current_value: list[str] = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line.startswith((" ", "\t")) and current_name:
            current_value.append(line.strip())
            continue
        if current_name is not None:
            fields.append((current_name, " ".join(current_value).strip()))
            if len(fields) >= MAX_HEADER_FIELDS:
                return fields, True
        current_name = None
        current_value = []
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        if not re.fullmatch(r"[!-9;-~]+", name):
            continue
        current_name = name.lower()
        current_value = [value.strip()]

    if current_name is not None and len(fields) < MAX_HEADER_FIELDS:
        fields.append((current_name, " ".join(current_value).strip()))
    return fields, limited or len(fields) >= MAX_HEADER_FIELDS


def normalize_domain(domain: str) -> str:
    value = domain.strip().strip(".").lower()
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        return value


def parse_address(value: str) -> dict[str, Any]:
    display_name, address = parseaddr(value)
    if not address or "@" not in address:
        return {
            "display_name": display_name.strip(),
            "address": address,
            "domain": "",
            "malformed": True,
        }
    local, domain = address.rsplit("@", 1)
    normalized_domain = normalize_domain(domain)
    return {
        "display_name": display_name.strip(),
        "address": address,
        "domain": normalized_domain,
        "malformed": not bool(local and normalized_domain),
        "punycode": "xn--" in normalized_domain,
    }


def _report_status(authserv_id: str, settings: Settings) -> str:
    if not authserv_id:
        return "unknown"
    if (
        settings.auth_results_provenance_established
        and authserv_id.lower() in settings.trusted_auth_servers
    ):
        return "trusted_report"
    return "untrusted_report"


def _properties(value: str) -> dict[str, str]:
    return {
        match.group(1).lower(): re.sub(
            r"\\(.)", r"\1", match.group(2) if match.group(2) is not None else match.group(3)
        ).strip()
        for match in PROPERTY_RE.finditer(value)
        if match.group(1).lower() in ALLOWED_AUTH_PROPERTIES
    }


def _strip_comments(value: str) -> tuple[str, bool]:
    output: list[str] = []
    depth = 0
    quoted = False
    escaped = False
    malformed = False
    for character in value:
        if escaped:
            if depth == 0:
                output.append(character)
            escaped = False
            continue
        if character == "\\":
            if depth == 0:
                output.append(character)
            escaped = True
            continue
        if depth:
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
            continue
        if character == '"' and not escaped:
            quoted = not quoted
            output.append(character)
        elif character == "(" and not quoted:
            depth = 1
            output.append(" ")
        else:
            output.append(character)
    if depth or quoted:
        malformed = True
    return "".join(output), malformed


def _split_auth_results(value: str) -> tuple[list[str], bool]:
    segments: list[str] = []
    start = 0
    depth = 0
    quoted = False
    escaped = False
    malformed = False
    for index, character in enumerate(value):
        if escaped:
            escaped = False
            continue
        if character == "\\":
            escaped = True
            continue
        if depth:
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
            continue
        if character == '"':
            quoted = not quoted
        elif character == "(" and not quoted:
            depth = 1
        elif character == ";" and not quoted:
            segments.append(value[start:index])
            start = index + 1
    if depth or quoted or escaped:
        malformed = True
    segments.append(value[start:])
    return segments, malformed


def _parse_auth_results(
    fields: list[tuple[str, str]],
    settings: Settings,
) -> list[AuthenticationResult]:
    records: list[AuthenticationResult] = []
    for name, value in fields:
        if name != "authentication-results":
            continue
        segments, split_malformed = _split_auth_results(value)
        first_segment = segments.pop(0) if segments else ""
        authserv_candidate, comment_malformed = _strip_comments(first_segment)
        authserv_candidate = authserv_candidate.strip()
        has_separator = len(segments) > 0
        authserv_valid = (
            has_separator
            and not comment_malformed
            and len(authserv_candidate) <= 255
            and AUTH_SERV_ID_RE.fullmatch(authserv_candidate) is not None
        )
        authserv_id = authserv_candidate.lower() if authserv_valid else ""
        status = _report_status(authserv_id, settings)
        clause_segments = segments if authserv_valid else [first_segment, *segments]
        methods: list[ReportedMethod] = []
        malformed_clause = False
        for segment in clause_segments:
            clause, clause_comment_malformed = _strip_comments(segment)
            clause = clause.strip()
            if not clause:
                continue
            if re.fullmatch(r"[0-9]+", clause):
                continue
            match = AUTH_METHOD_RE.fullmatch(clause)
            if not match:
                malformed_clause = True
                continue
            method = match.group(1).lower().split("/", 1)[0]
            reported = match.group(2).lower()
            properties_and_reason = match.group(3)
            valid_tail = AUTH_CLAUSE_TAIL_RE.fullmatch(properties_and_reason) is not None
            result = (
                reported
                if valid_tail and reported in KNOWN_AUTH_RESULTS
                else "unknown"
            )
            malformed_clause = malformed_clause or not valid_tail
            reason_match = re.search(
                r"\breason\s*=\s*(?:\"((?:\\.|[^\"\\])*)\"|([^;\s)]+))",
                properties_and_reason,
                re.IGNORECASE,
            )
            reason = None
            if reason_match:
                reason_value = (
                    reason_match.group(1)
                    if reason_match.group(1) is not None
                    else reason_match.group(2)
                )
                reason = re.sub(r"\\(.)", r"\1", reason_value)[:500]
            malformed_clause = malformed_clause or clause_comment_malformed
            methods.append(ReportedMethod(
                method=method,
                result=result,
                reason=reason,
                properties=_properties(properties_and_reason),
                status=(
                    "unknown"
                    if not authserv_valid or clause_comment_malformed or split_malformed
                    else status
                ),
            ))
        records.append(AuthenticationResult(
            authserv_id=authserv_id,
            status=status,
            source="Authentication-Results",
            methods=methods,
            malformed=(
                not authserv_valid
                or not methods
                or split_malformed
                or comment_malformed
                or malformed_clause
            ),
        ))
    return records


def _parse_received_spf(
    fields: list[tuple[str, str]],
    settings: Settings,
) -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    for name, value in fields:
        if name != "received-spf":
            continue
        result_match = re.match(r"\s*([A-Za-z][A-Za-z0-9_-]*)", value)
        result_value = result_match.group(1).lower() if result_match else "unknown"
        result = result_value if result_value in KNOWN_AUTH_RESULTS else "unknown"
        properties = {
            match.group(1).lower(): (match.group(2) or match.group(3)).strip()
            for match in re.finditer(
                r"\b(receiver|client-ip|envelope-from|helo)\s*=\s*"
                r"(?:\"([^\"]*)\"|([^\s;]+))",
                value,
                re.IGNORECASE,
            )
        }
        receiver = properties.get("receiver", "").lower()
        status = (
            "trusted_report"
            if settings.auth_results_provenance_established
            and receiver in settings.trusted_auth_servers
            else "untrusted_report"
        )
        reports.append({
            "result": result,
            "status": status,
            "source": "Received-SPF",
            "properties": properties,
        })
    return reports


def _parse_dkim_signatures(fields: list[tuple[str, str]]) -> list[DKIMSignature]:
    signatures: list[DKIMSignature] = []
    for name, value in fields:
        if name != "dkim-signature":
            continue
        tags: dict[str, str] = {}
        for entry in value.split(";"):
            if "=" not in entry:
                continue
            key, tag_value = entry.split("=", 1)
            key = key.strip().lower()
            if key in DKIM_TAGS:
                tags[key] = tag_value.strip()[:4096]
        signatures.append(DKIMSignature(
            tags=tags,
            status="not_available",
            verification="not_performed",
            limitations=["Complete signed MIME data and DNS key verification were unavailable."],
        ))
    return signatures


def _arc_tags(value: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for entry in value.split(";"):
        if "=" in entry:
            key, tag_value = entry.split("=", 1)
            tags[key.strip().lower()] = tag_value.strip()
    return tags


def _parse_arc(fields: list[tuple[str, str]]) -> ARCAnalysis:
    arc_fields = {
        "arc-authentication-results": [],
        "arc-message-signature": [],
        "arc-seal": [],
    }
    for name, value in fields:
        if name in arc_fields:
            arc_fields[name].append(value)
    if not any(arc_fields.values()):
        return ARCAnalysis(present=False, status="not_available")

    instances: dict[int, dict[str, Any]] = {}
    for name, values in arc_fields.items():
        kind = name.removeprefix("arc-").replace("-", "_")
        for value in values:
            tags = _arc_tags(value)
            try:
                instance = int(tags.get("i", ""))
            except ValueError:
                continue
            entry = instances.setdefault(instance, {"instance": instance})
            entry[kind] = {
                key: tags.get(key)
                for key in ("d", "s", "a", "i")
                if tags.get(key) is not None
            }
            if kind == "authentication_results":
                auth_segments, _ = _split_auth_results(value)
                reported_results = []
                for segment in auth_segments:
                    clause, _ = _strip_comments(segment)
                    match = AUTH_METHOD_RE.fullmatch(clause.strip())
                    if match:
                        method = match.group(1).lower().split("/", 1)[0]
                        reported = match.group(2).lower()
                        reported_results.append({
                            "method": method,
                            "result": (
                                reported if reported in KNOWN_AUTH_RESULTS else "unknown"
                            ),
                            "status": "untrusted_report",
                        })
                entry[kind]["reported_results"] = reported_results
    return ARCAnalysis(
        present=True,
        status="unknown",
        chain=[instances[index] for index in sorted(instances)],
        limitations=["ARC fields were parsed only; the complete cryptographic chain was not verified."],
    )


def _ip_status(value: str) -> dict[str, str]:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return {"address": value, "status": "malformed"}
    if address.is_global:
        status = "public"
    elif address.is_private:
        status = "private"
    else:
        status = "reserved"
    return {"address": str(address), "status": status}


def _parse_received(
    fields: list[tuple[str, str]],
    settings: Settings,
) -> list[dict[str, Any]]:
    hops = []
    for name, value in fields:
        if name != "received":
            continue
        from_match = re.search(r"\bfrom\s+([^\s(;]+)", value, re.IGNORECASE)
        by_match = re.search(r"\bby\s+([^\s(;]+)", value, re.IGNORECASE)
        with_match = re.search(r"\bwith\s+([^\s;]+)", value, re.IGNORECASE)
        id_match = re.search(r"\bid\s+([^\s;]+)", value, re.IGNORECASE)
        date_match = re.search(r";\s*(.*?)\s*$", value)
        ip_info = None
        for candidate in RECEIVED_IP_RE.findall(value):
            info = _ip_status(candidate)
            if info["status"] != "malformed":
                ip_info = info
                break
        by_host = by_match.group(1).rstrip(".").lower() if by_match else ""
        hops.append({
            "from": from_match.group(1) if from_match else None,
            "by": by_match.group(1) if by_match else None,
            "with": with_match.group(1) if with_match else None,
            "id": id_match.group(1) if id_match else None,
            "timestamp": date_match.group(1)[:128] if date_match else None,
            "ip": ip_info,
            "trust": (
                "trusted_infrastructure"
                if by_host in settings.trusted_receiving_hops
                else "claim"
            ),
        })
    return hops


def _parse_provider_signals(
    fields: list[tuple[str, str]],
    settings: Settings,
) -> dict[str, Any]:
    signals: dict[str, str] = {}
    for name, value in fields:
        label = MICROSOFT_HEADERS.get(name)
        if label:
            signals[label] = value[:300]
        elif name == "x-microsoft-antispam":
            bcl = re.search(r"\bBCL\s*:\s*([0-9]+)", value, re.IGNORECASE)
            if bcl:
                signals["BCL"] = bcl.group(1)
    return {
        "status": (
            "trusted_report"
            if settings.microsoft_headers_provenance_established
            else "untrusted_report"
        ),
        "signals": signals,
    }


def _check_status(reports: list[dict[str, Any]]) -> str:
    if not reports:
        return "not_available"
    if all(report["status"] == "unknown" for report in reports):
        return "unknown"
    if all(report["status"] == "trusted_report" for report in reports):
        return "trusted_report"
    return "untrusted_report"


def _reported_result(reports: list[dict[str, Any]]) -> str:
    results = {report["result"] for report in reports}
    if not results:
        return "missing"
    if len(results) > 1:
        return "conflicting"
    return next(iter(results))


def analyze_headers(raw: str, settings: Settings) -> HeaderAnalysis:
    fields, limited = unfold_headers(raw)
    field_counts = Counter(name for name, _ in fields)
    auth_records = _parse_auth_results(fields, settings)

    spf_reports: list[dict[str, Any]] = []
    dkim_reports: list[dict[str, Any]] = []
    dmarc_reports: list[dict[str, Any]] = []
    for record in auth_records:
        for method in record.methods:
            report = {
                "result": method.result,
                "status": method.status,
                "authserv_id": record.authserv_id,
                "source": record.source,
                "properties": method.properties,
                "reason": method.reason,
            }
            if method.method == "spf":
                spf_reports.append(report)
            elif method.method == "dkim":
                dkim_reports.append(report)
            elif method.method == "dmarc":
                dmarc_reports.append(report)

    received_spf = _parse_received_spf(fields, settings)
    spf_reports.extend(received_spf)
    dkim_signatures = _parse_dkim_signatures(fields)
    received_hops = _parse_received(fields, settings)
    indicators: list[Indicator] = []

    duplicate_singletons = {
        name: count for name, count in field_counts.items()
        if name in SINGLETON_HEADERS and count > 1
    }
    if duplicate_singletons:
        indicators.append(Indicator(
            code="DUPLICATE_SINGLETON_HEADERS",
            severity="medium",
            explanation="One or more singleton header fields occur more than once.",
            evidence={"fields": duplicate_singletons},
        ))

    values = {name: [value for field_name, value in fields if field_name == name]
              for name in ("from", "sender", "reply-to", "return-path", "date", "message-id",
                           "in-reply-to", "references", "resent-from", "resent-sender",
                           "resent-to", "resent-cc", "resent-date", "resent-message-id")}
    if not values["from"]:
        indicators.append(Indicator(
            code="MISSING_FROM",
            severity="medium",
            explanation="The message has no From field.",
        ))

    addresses: dict[str, Any] = {}
    for header_name, output_name in (
        ("from", "from"),
        ("sender", "sender"),
        ("reply-to", "reply_to"),
        ("return-path", "return_path"),
    ):
        if values[header_name]:
            addresses[output_name] = parse_address(values[header_name][0])
            if addresses[output_name]["malformed"]:
                indicators.append(Indicator(
                    code=f"MALFORMED_{header_name.upper().replace('-', '_')}",
                    severity="medium",
                    explanation=f"The {header_name} address could not be parsed reliably.",
                ))
            if addresses[output_name].get("punycode"):
                indicators.append(Indicator(
                    code="PUNYCODE_IDENTITY_DOMAIN",
                    severity="low",
                    explanation="An identity domain uses an IDNA punycode label.",
                    evidence={"field": header_name},
                ))

    from_domain = addresses.get("from", {}).get("domain")
    if from_domain:
        for header_name, output_name, label in (
            ("sender", "sender", "Sender"),
            ("reply-to", "reply_to", "Reply-To"),
            ("return-path", "return_path", "Return-Path"),
        ):
            other_domain = addresses.get(output_name, {}).get("domain")
            if other_domain and other_domain != from_domain:
                indicators.append(Indicator(
                    code=f"{header_name.upper().replace('-', '_')}_FROM_DOMAIN_MISMATCH",
                    severity="medium",
                    explanation=f"{label} domain differs from From; this warrants review, not a phishing conclusion.",
                    evidence={"from_domain": from_domain, "other_domain": other_domain},
                ))

    date_value = values["date"][0] if values["date"] else None
    if date_value:
        try:
            parsed_date = parsedate_to_datetime(date_value)
            if parsed_date is None:
                raise ValueError("Invalid date")
            if parsed_date.utcoffset() is None:
                indicators.append(Indicator(
                    code="DATE_TIMEZONE_MISSING",
                    severity="low",
                    explanation="The Date field does not include an explicit timezone.",
                ))
        except (TypeError, ValueError, OverflowError):
            indicators.append(Indicator(
                code="MALFORMED_DATE",
                severity="medium",
                explanation="The Date field could not be parsed as a valid date.",
            ))

    message_id = values["message-id"][0] if values["message-id"] else None
    if message_id and not re.fullmatch(r"\s*<[^<>\s@]+@[^<>\s@]+>\s*", message_id):
        indicators.append(Indicator(
            code="MALFORMED_MESSAGE_ID",
            severity="low",
            explanation="The Message-ID field does not match the expected basic format.",
        ))

    identity: dict[str, Any] = {
        "addresses": addresses,
        "date": date_value,
        "message_id": message_id,
        "in_reply_to": values["in-reply-to"][0] if values["in-reply-to"] else None,
        "references_count": len(values["references"]),
        "resent_from": values["resent-from"],
        "resent_sender": values["resent-sender"],
        "resent_date": values["resent-date"],
        "resent_message_id": values["resent-message-id"],
        "recipient_field_counts": {
            "to": field_counts.get("to", 0),
            "cc": field_counts.get("cc", 0),
            "resent_to": field_counts.get("resent-to", 0),
            "resent_cc": field_counts.get("resent-cc", 0),
        },
    }

    limitations = [
        "SPF, DKIM, DMARC, and ARC were not independently verified from internet headers.",
        "SPF verification needs authoritative SMTP client and envelope identities plus DNS evaluation.",
        "DKIM verification needs the complete signed message and the selector's DNS public key.",
        "DMARC verification needs a valid From identity, authenticated aligned identifiers, and DNS policy.",
        "ARC fields are parsed only; cryptographic chain validation was not performed.",
        "No geolocation, reverse DNS, public-suffix comparison, or Unicode lookalike scoring was performed.",
        "Recipient address values and raw Received lines are omitted from the response.",
    ]
    if limited:
        limitations.append("Input exceeded the parser size or field limit; findings may be incomplete.")

    spf_status = _check_status(spf_reports)
    dkim_status = _check_status(dkim_reports)
    dmarc_status = _check_status(dmarc_reports)
    spf = SPFAnalysis(
        status=spf_status,
        result=_reported_result(spf_reports),
        reported_results=spf_reports,
        received_spf=received_spf,
        independently_verified=False,
    )
    dkim = DKIMAnalysis(
        status=dkim_status if dkim_reports else "not_available",
        signatures=dkim_signatures,
        reported_results=dkim_reports,
        independently_verified=False,
    )
    dmarc = DMARCAnalysis(
        status=dmarc_status,
        result=_reported_result(dmarc_reports),
        reported_results=dmarc_reports,
        independently_verified=False,
    )
    return HeaderAnalysis(
        status="partial" if limited or not raw else "completed",
        authentication_results=auth_records,
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        arc=_parse_arc(fields),
        normalized_identity=identity,
        received_hops=received_hops,
        provider_signals=_parse_provider_signals(fields, settings),
        indicators=indicators,
        summary="Header claims are parsed with trust labels; no authentication protocol was independently verified.",
        limitations=limitations,
    )
