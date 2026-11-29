import ipaddress
import re
import unicodedata
from collections import Counter
from datetime import datetime, timedelta
from email.message import Message
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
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
RECEIVED_SPF_PROPERTY_RE = re.compile(
    r"\b(receiver|client-ip|envelope-from|helo)\s*=\s*"
    r"(?:\"((?:\\.|[^\"\\])*)\"|([^\s;()]+))",
    re.IGNORECASE,
)
REDACTED_AUTH_PROPERTIES = {"smtp.rcptto", "smtp.rcvto"}
AUTH_SERV_VALUE_RE = re.compile(
    r"^(?P<id>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?"
    r"|\[(?:IPv6:)?[0-9A-Fa-f:.]+\])(?:\s+(?P<version>[0-9]+))?$",
    re.IGNORECASE,
)
RECEIVED_IP_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9.])|"
    r"\[(?:IPv6:)?[0-9A-Fa-f:]{2,45}\]|"
    r"(?<![A-Za-z0-9])IPv6:[0-9A-Fa-f:]{2,45}(?![A-Za-z0-9])",
    re.IGNORECASE,
)
SINGLETON_HEADERS = {
    "from", "sender", "reply-to", "return-path", "date", "message-id",
    "mime-version", "content-type", "content-transfer-encoding",
    "content-disposition", "user-agent", "x-mailer",
}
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
    "x-ms-exchange-organization-authas": "AuthAs",
    "x-ms-exchange-organization-authsource": "AuthSource",
    "x-ms-exchange-cross-tenant-authas": "CrossTenantAuthAs",
    "x-ms-exchange-cross-tenant-authsource": "CrossTenantAuthSource",
    "x-ms-exchange-cross-tenant-network-message-id": "CrossTenantNetworkMessageId",
    "x-ms-exchange-cross-tenant-id": "CrossTenantId",
    "x-ms-exchange-transport-endtoendlatency": "TransportEndToEndLatency",
    "x-ms-exchange-organization-messagedirectionality": "MessageDirectionality",
}


def unfold_headers(raw: str) -> tuple[list[tuple[str, str]], bool, int]:
    text = raw or ""
    encoded = text.encode("utf-8", "replace")
    limited = len(encoded) > MAX_HEADER_BYTES
    if limited:
        text = encoded[:MAX_HEADER_BYTES].decode("utf-8", "replace")

    fields: list[tuple[str, str]] = []
    current_name: str | None = None
    current_value: list[str] = []
    malformed_lines = 0
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line.startswith((" ", "\t")) and current_name:
            current_value.append(line.strip())
            continue
        if line.startswith((" ", "\t")):
            malformed_lines += 1
            continue
        if current_name is not None:
            fields.append((current_name, " ".join(current_value).strip()))
            if len(fields) >= MAX_HEADER_FIELDS:
                return fields, True, malformed_lines
        current_name = None
        current_value = []
        if not line:
            continue
        if ":" not in line:
            malformed_lines += 1
            continue
        name, value = line.split(":", 1)
        if not re.fullmatch(r"[!-9;-~]+", name):
            malformed_lines += 1
            continue
        if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", value):
            malformed_lines += 1
        current_name = name.lower()
        current_value = [value.strip()]

    if current_name is not None and len(fields) < MAX_HEADER_FIELDS:
        fields.append((current_name, " ".join(current_value).strip()))
    return fields, limited or len(fields) >= MAX_HEADER_FIELDS, malformed_lines


def normalize_domain(domain: str) -> str:
    value = domain.strip().strip(".").lower()
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        return value


def parse_address(value: str) -> dict[str, Any]:
    display_name, address = parseaddr(value)
    if not address or "@" not in address or "\r" in address or "\n" in address:
        return {
            "display_name": display_name.strip(),
            "address": address,
            "domain": "",
            "malformed": True,
        }
    local, domain = address.rsplit("@", 1)
    normalized_domain = normalize_domain(domain)
    scripts = {
        name.split(" ", 1)[0]
        for character in domain
        if character.isalpha()
        for name in [unicodedata.name(character, "")]
        if name and name.split(" ", 1)[0] not in {"MODIFIER", "COMBINING"}
    }
    return {
        "display_name": display_name.strip(),
        "address": address,
        "domain": normalized_domain,
        "malformed": not bool(local and normalized_domain),
        "punycode": "xn--" in normalized_domain,
        "internationalized": any(ord(character) > 127 for character in domain),
        "mixed_scripts": len(scripts) > 1,
    }


def _parse_address_values(values: list[str]) -> tuple[list[dict[str, Any]], int]:
    parsed: list[dict[str, Any]] = []
    malformed_count = 0
    for display_name, address in getaddresses(values):
        if not display_name and not address:
            continue
        candidate = f"{display_name} <{address}>" if display_name else address
        item = parse_address(candidate)
        if item["malformed"]:
            malformed_count += 1
        else:
            parsed.append(item)
    if values and not parsed and malformed_count == 0:
        malformed_count = len(values)
    return parsed, malformed_count


def _report_status(authserv_id: str, settings: Settings) -> str:
    if not authserv_id:
        return "unknown"
    if (
        settings.auth_results_provenance_established
        and authserv_id.lower().rstrip(".") in settings.trusted_auth_servers
    ):
        return "trusted_report"
    return "untrusted_report"


def _properties(value: str) -> dict[str, str]:
    return {
        match.group(1).lower(): re.sub(
            r"\\(.)", r"\1", match.group(2) if match.group(2) is not None else match.group(3)
        ).strip()[:500]
        for match in PROPERTY_RE.finditer(value)
        if match.group(1).lower() not in REDACTED_AUTH_PROPERTIES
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


def _parse_auth_result_value(
    value: str,
    settings: Settings,
    source: str = "Authentication-Results",
    trust_eligible: bool = True,
) -> AuthenticationResult:
    segments, split_malformed = _split_auth_results(value)
    first_segment = segments.pop(0) if segments else ""
    authserv_candidate, comment_malformed = _strip_comments(first_segment)
    authserv_candidate = authserv_candidate.strip()
    authserv_match = AUTH_SERV_VALUE_RE.fullmatch(authserv_candidate)
    authserv_valid = (
        len(segments) > 0
        and not comment_malformed
        and authserv_match is not None
        and len(authserv_match.group("id")) <= 255
    )
    authserv_id = (
        authserv_match.group("id").lower().rstrip(".")
        if authserv_valid and authserv_match
        else ""
    )
    version = authserv_match.group("version") if authserv_valid and authserv_match else None
    status = _report_status(authserv_id, settings) if trust_eligible else "untrusted_report"
    clause_segments = segments if authserv_valid else [first_segment, *segments]
    methods: list[ReportedMethod] = []
    malformed_clause = False
    for segment in clause_segments:
        clause, clause_comment_malformed = _strip_comments(segment)
        clause = clause.strip()
        if not clause or re.fullmatch(r"[0-9]+", clause):
            continue
        match = AUTH_METHOD_RE.fullmatch(clause)
        if not match:
            malformed_clause = True
            continue
        method_token = match.group(1).lower()
        method, _, method_version = method_token.partition("/")
        reported = match.group(2).lower()
        properties_and_reason = match.group(3)
        valid_tail = AUTH_CLAUSE_TAIL_RE.fullmatch(properties_and_reason) is not None
        result = reported if valid_tail and reported in KNOWN_AUTH_RESULTS else "unknown"
        malformed_clause = malformed_clause or not valid_tail or clause_comment_malformed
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
        method_status = (
            "unknown"
            if not authserv_valid or clause_comment_malformed or split_malformed
            else status
        )
        methods.append(ReportedMethod(
            method=method,
            method_version=method_version or None,
            result=result,
            reason=reason,
            properties=_properties(properties_and_reason),
            status=method_status,
        ))
    return AuthenticationResult(
        authserv_id=authserv_id,
        status=status if authserv_valid else "unknown",
        source=source,
        version=version,
        methods=methods,
        malformed=(
            not authserv_valid
            or not methods
            or split_malformed
            or comment_malformed
            or malformed_clause
        ),
    )


def _parse_auth_results(
    fields: list[tuple[str, str]],
    settings: Settings,
) -> list[AuthenticationResult]:
    return [
        _parse_auth_result_value(value, settings)
        for name, value in fields
        if name == "authentication-results"
    ]


def _parse_received_spf(
    fields: list[tuple[str, str]],
    settings: Settings,
) -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    for name, value in fields:
        if name != "received-spf":
            continue
        clean_value, _ = _strip_comments(value)
        result_match = re.match(r"\s*([A-Za-z][A-Za-z0-9_-]*)", clean_value)
        result_value = result_match.group(1).lower() if result_match else "unknown"
        result = result_value if result_value in KNOWN_AUTH_RESULTS else "unknown"
        properties: dict[str, str] = {}
        for match in RECEIVED_SPF_PROPERTY_RE.finditer(clean_value):
            raw_property = match.group(2) if match.group(2) is not None else match.group(3)
            properties[match.group(1).lower()] = re.sub(r"\\(.)", r"\1", raw_property).strip()
        receiver = normalize_domain(properties.get("receiver", ""))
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
            "report_state": "parsed",
            "independently_verified": False,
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
            malformed=not all(tags.get(tag) for tag in ("a", "d", "s")),
        ))
    return signatures


def _arc_tags(value: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for entry in value.split(";"):
        if "=" in entry:
            key, tag_value = entry.split("=", 1)
            tags[key.strip().lower()] = tag_value.strip()
    return tags


def _parse_arc(fields: list[tuple[str, str]], settings: Settings) -> ARCAnalysis:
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
    malformed_fields = 0
    for name, values in arc_fields.items():
        kind = name.removeprefix("arc-").replace("-", "_")
        for value in values:
            segments, split_malformed = _split_auth_results(value)
            tag_value = value
            if kind == "authentication_results" and segments:
                tag_value = ";".join(segments[:1])
            tags = _arc_tags(tag_value)
            try:
                instance = int(tags.get("i", ""))
            except ValueError:
                malformed_fields += 1
                continue
            entry = instances.setdefault(instance, {"instance": instance})
            if kind in entry:
                entry.setdefault("duplicate_fields", []).append(kind)
            if split_malformed or instance < 1:
                malformed_fields += 1
            entry[kind] = {
                key: tags.get(key)
                for key in ("d", "s", "a", "i", "cv")
                if tags.get(key) is not None
            }
            if kind == "authentication_results":
                aar_value = ";".join(segments[1:]) if len(segments) > 1 else ""
                auth_report = _parse_auth_result_value(
                    aar_value,
                    settings,
                    source="ARC-Authentication-Results",
                    trust_eligible=False,
                )
                entry[kind]["authentication_report"] = auth_report.model_dump()
                entry[kind]["reported_results"] = [
                    {
                        "method": method.method,
                        "result": method.result,
                        "status": method.status,
                        "authserv_id": auth_report.authserv_id,
                        "source": auth_report.source,
                        "properties": method.properties,
                        "reason": method.reason,
                        "independently_verified": False,
                    }
                    for method in auth_report.methods
                ]
            elif kind in {"message_signature", "seal"}:
                entry[kind]["status"] = "untrusted_report"
                entry[kind]["independently_verified"] = False
                entry[kind]["malformed"] = not all(
                    tags.get(tag) for tag in ("a", "d", "s", "b")
                )
    for instance, entry in instances.items():
        if not {"authentication_results", "message_signature", "seal"}.issubset(entry):
            entry["incomplete_set"] = True
        if instance > 1 and instance - 1 not in instances:
            entry["missing_previous_instance"] = instance - 1
    return ARCAnalysis(
        present=True,
        status="unknown",
        chain=[instances[index] for index in sorted(instances)],
        limitations=[
            "ARC was not independently verified: the complete ARC set sequence, exact message data, DNS keys, and cryptographic signatures were unavailable or were not validated.",
        ] + (
            ["One or more ARC fields had a missing/malformed instance or duplicate set member."]
            if malformed_fields or any(entry.get("incomplete_set") for entry in instances.values())
            else []
        ),
    )


def _ip_status(value: str) -> dict[str, str]:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return {"address": value, "status": "malformed"}
    private_networks = (
        (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
         ipaddress.ip_network("192.168.0.0/16"))
        if address.version == 4
        else (ipaddress.ip_network("fc00::/7"),)
    )
    if address.is_global:
        status = "public"
    elif any(address in network for network in private_networks):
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
        clean_value, _ = _strip_comments(value)
        from_match = re.search(r"\bfrom\s+([^\s(;]+)", clean_value, re.IGNORECASE)
        by_match = re.search(r"\bby\s+([^\s(;]+)", clean_value, re.IGNORECASE)
        with_match = re.search(r"\bwith\s+([^\s;]+)", clean_value, re.IGNORECASE)
        id_match = re.search(r"\bid\s+([^\s;]+)", clean_value, re.IGNORECASE)
        date_match = re.search(r";\s*(.*?)\s*$", value)
        ip_info = []
        seen_ips = set()
        for candidate in RECEIVED_IP_RE.findall(value):
            normalized_candidate = re.sub(r"^\[?(?:IPv6:)?", "", candidate, flags=re.IGNORECASE)
            normalized_candidate = normalized_candidate.rstrip("]")
            info = _ip_status(normalized_candidate)
            if normalized_candidate not in seen_ips:
                seen_ips.add(normalized_candidate)
                ip_info.append(info)
        timestamp = None
        timestamp_status = "missing"
        if date_match:
            try:
                parsed_date = parsedate_to_datetime(date_match.group(1))
                if parsed_date is not None:
                    timestamp = parsed_date.isoformat()
                    timestamp_status = "parsed"
                else:
                    timestamp_status = "malformed"
            except (TypeError, ValueError, OverflowError):
                timestamp_status = "malformed"
        by_host = normalize_domain(by_match.group(1)) if by_match else ""
        hops.append({
            "from": from_match.group(1) if from_match else None,
            "by": by_match.group(1) if by_match else None,
            "with": with_match.group(1) if with_match else None,
            "id": id_match.group(1) if id_match else None,
            "timestamp": timestamp,
            "timestamp_status": timestamp_status,
            "ip_addresses": ip_info,
            "recipient_routing_present": bool(
                re.search(r"\bfor\s+<[^>]+>", clean_value, re.IGNORECASE)
            ),
            "malformed": not bool(by_match and (from_match or with_match)),
            "trust": (
                "trusted_report"
                if (
                    settings.received_hops_provenance_established
                    and by_host in settings.trusted_receiving_hops
                )
                else "untrusted_report"
            ),
        })
    return hops


def _parse_provider_signals(
    fields: list[tuple[str, str]],
    settings: Settings,
) -> dict[str, Any]:
    signals: dict[str, list[str]] = {}
    for name, value in fields:
        label = MICROSOFT_HEADERS.get(name)
        if label:
            signals.setdefault(label, []).append(value[:300])
        elif name == "x-microsoft-antispam":
            for key, label in (("BCL", "BCL"), ("PCL", "PCL")):
                found = re.search(rf"\b{key}\s*:\s*([0-9]+)", value, re.IGNORECASE)
                if found:
                    signals.setdefault(label, []).append(found.group(1))
    return {
        "status": (
            "trusted_report"
            if settings.microsoft_headers_provenance_established
            else "untrusted_report"
        ),
        "signals": signals,
    }


def _header_values(fields: list[tuple[str, str]], name: str) -> list[str]:
    return [value for field_name, value in fields if field_name == name]


def _parse_header_datetime(value: str) -> tuple[str | None, str]:
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):
        return None, "malformed"
    if parsed is None:
        return None, "malformed"
    if parsed.utcoffset() is None:
        return parsed.isoformat(), "timezone_missing"
    return parsed.isoformat(), "parsed"


def _parse_message_id_values(values: list[str]) -> tuple[list[str], int]:
    parsed: list[str] = []
    malformed_count = 0
    for value in values:
        identifiers = re.findall(r"<[^<>\s@]+@[^<>\s@]+>", value)
        if identifiers:
            parsed.extend(identifier[:500] for identifier in identifiers[:50])
        elif value.strip():
            malformed_count += 1
    return parsed, malformed_count


def _addressing_details(
    fields: list[tuple[str, str]],
    field_counts: Counter[str],
    indicators: list[Indicator],
) -> tuple[dict[str, Any], dict[str, Any]]:
    address_headers = {
        "from": "from",
        "sender": "sender",
        "reply-to": "reply_to",
        "return-path": "return_path",
        "resent-from": "resent_from",
        "resent-sender": "resent_sender",
    }
    addresses: dict[str, Any] = {}
    parsed_by_header: dict[str, list[dict[str, Any]]] = {}
    summaries: dict[str, Any] = {}
    for header_name, output_name in address_headers.items():
        values = _header_values(fields, header_name)
        parsed, malformed_count = _parse_address_values(values)
        parsed_by_header[header_name] = parsed
        summaries[header_name] = {
            "field_count": len(values),
            "address_count": len(parsed),
            "malformed_count": malformed_count,
            "values_omitted": False,
        }
        if not values:
            continue
        if output_name in {"from", "sender", "reply_to", "return_path"}:
            if parsed:
                addresses[output_name] = {
                    **parsed[0],
                    "values": parsed,
                    "conflicting": len({
                    item["address"].lower() for item in parsed
                    }) > 1,
                }
        else:
            summaries[header_name]["normalized_values"] = parsed
        if malformed_count:
            indicators.append(Indicator(
                code=f"MALFORMED_{header_name.upper().replace('-', '_')}",
                severity="medium",
                explanation=f"One or more {header_name} address values could not be parsed reliably.",
                evidence={"field_count": len(values), "malformed_count": malformed_count},
            ))
        if header_name == "from" and len(parsed) > 1:
            indicators.append(Indicator(
                code="MULTIPLE_FROM_MAILBOXES",
                severity="medium",
                explanation="The From field contains multiple mailbox identities.",
                evidence={"mailbox_count": len(parsed)},
            ))
        if header_name in {"sender", "return-path"} and len(parsed) > 1:
            indicators.append(Indicator(
                code=f"MULTIPLE_{header_name.upper().replace('-', '_')}_MAILBOXES",
                severity="medium",
                explanation=f"The {header_name} field contains multiple mailbox identities.",
                evidence={"mailbox_count": len(parsed)},
            ))

    recipient_headers = (
        "to", "cc", "bcc", "delivered-to", "x-original-to",
        "resent-to", "resent-cc", "resent-bcc",
    )
    recipient_fields: dict[str, Any] = {}
    for header_name in recipient_headers:
        values = _header_values(fields, header_name)
        _, malformed_count = _parse_address_values(values)
        mailbox_count = sum(len(getaddresses([value])) for value in values)
        recipient_fields[header_name] = {
            "field_count": len(values),
            "mailbox_count": mailbox_count,
            "malformed_count": malformed_count,
            "values_omitted": True,
        }
        if malformed_count:
            indicators.append(Indicator(
                code=f"MALFORMED_{header_name.upper().replace('-', '_')}",
                severity="low",
                explanation=f"One or more {header_name} fields could not be parsed; recipient values are omitted.",
                evidence={"field_count": len(values), "malformed_count": malformed_count},
            ))

    from_values = parsed_by_header.get("from", [])
    if not from_values:
        indicators.append(Indicator(
            code="MISSING_FROM",
            severity="medium",
            explanation="The message has no usable From mailbox.",
        ))
    from_domains = {item["domain"] for item in from_values}
    from_addresses = {item["address"].lower() for item in from_values}
    if len(from_addresses) > 1:
        indicators.append(Indicator(
            code="CONFLICTING_FROM_VALUES",
            severity="medium",
            explanation="Multiple different From mailbox identities were reported.",
        ))
    for header_name, label in (
        ("sender", "Sender"),
        ("reply-to", "Reply-To"),
        ("return-path", "Return-Path"),
    ):
        candidates = parsed_by_header.get(header_name, [])
        mismatched_domains = [
            item["domain"] for item in candidates if item["domain"] not in from_domains
        ]
        if from_domains and mismatched_domains:
            indicators.append(Indicator(
                code=f"{header_name.upper().replace('-', '_')}_FROM_DOMAIN_MISMATCH",
                severity="medium",
                explanation=f"{label} domain differs from From; this warrants review, not a phishing conclusion.",
                evidence={
                    "from_domains": sorted(from_domains),
                    "other_domains": sorted(set(mismatched_domains)),
                },
            ))

    for header_name, parsed in parsed_by_header.items():
        for item in parsed:
            if item.get("punycode"):
                indicators.append(Indicator(
                    code="PUNYCODE_IDENTITY_DOMAIN",
                    severity="low",
                    explanation="An identity domain uses an IDNA punycode label; visual similarity was not assessed.",
                    evidence={"field": header_name},
                ))
            elif item.get("internationalized"):
                indicators.append(Indicator(
                    code="INTERNATIONALIZED_IDENTITY_DOMAIN",
                    severity="low",
                    explanation="An identity domain contains Unicode characters; visual similarity was not assessed.",
                    evidence={"field": header_name},
                ))
            if item.get("mixed_scripts"):
                indicators.append(Indicator(
                    code="MIXED_SCRIPT_IDENTITY_DOMAIN",
                    severity="medium",
                    explanation="An identity domain mixes writing scripts and may be visually confusable; this is not proof of impersonation.",
                    evidence={"field": header_name},
                ))

    addressing = {
        "identity_fields": summaries,
        "recipient_fields": recipient_fields,
    }
    return addresses, addressing


def _message_metadata(
    fields: list[tuple[str, str]],
    field_counts: Counter[str],
    indicators: list[Indicator],
) -> dict[str, Any]:
    date_values = _header_values(fields, "date")
    date_iso = None
    date_status = "missing"
    if date_values:
        date_iso, date_status = _parse_header_datetime(date_values[0])
        if date_status == "malformed":
            indicators.append(Indicator(
                code="MALFORMED_DATE",
                severity="medium",
                explanation="The Date field could not be parsed as a valid RFC 5322 date.",
            ))
        elif date_status == "timezone_missing":
            indicators.append(Indicator(
                code="DATE_TIMEZONE_MISSING",
                severity="low",
                explanation="The Date field has no explicit timezone.",
            ))
    else:
        indicators.append(Indicator(
            code="MISSING_DATE",
            severity="info",
            explanation="No Date field was present.",
        ))
    message_ids = _header_values(fields, "message-id")
    message_id = message_ids[0].strip()[:500] if message_ids else None
    message_id_valid = bool(
        message_id
        and re.fullmatch(r"<[^<>\s@]+@[^<>\s@]+>", message_id)
    )
    if not message_ids:
        indicators.append(Indicator(
            code="MISSING_MESSAGE_ID",
            severity="info",
            explanation="No Message-ID field was present.",
        ))
    elif not message_id_valid:
        indicators.append(Indicator(
            code="MALFORMED_MESSAGE_ID",
            severity="low",
            explanation="The Message-ID field does not match the basic expected format.",
        ))
    in_reply_to_values = _header_values(fields, "in-reply-to")
    references_values = _header_values(fields, "references")
    in_reply_to_ids, malformed_in_reply_to = _parse_message_id_values(in_reply_to_values)
    reference_ids, malformed_references = _parse_message_id_values(references_values)
    if malformed_in_reply_to:
        indicators.append(Indicator(
            code="MALFORMED_IN_REPLY_TO",
            severity="low",
            explanation="One or more In-Reply-To values did not contain a valid message identifier.",
        ))
    if malformed_references:
        indicators.append(Indicator(
            code="MALFORMED_REFERENCES",
            severity="low",
            explanation="One or more References values did not contain a valid message identifier.",
        ))
    resent_date_values = _header_values(fields, "resent-date")
    resent_date = None
    resent_date_status = "missing"
    if resent_date_values:
        resent_date, resent_date_status = _parse_header_datetime(resent_date_values[0])
        if resent_date_status == "malformed":
            indicators.append(Indicator(
                code="MALFORMED_RESENT_DATE",
                severity="low",
                explanation="The Resent-Date field could not be parsed.",
            ))
    resent_message_ids, malformed_resent_message_id = _parse_message_id_values(
        _header_values(fields, "resent-message-id")
    )
    if malformed_resent_message_id:
        indicators.append(Indicator(
            code="MALFORMED_RESENT_MESSAGE_ID",
            severity="low",
            explanation="The Resent-Message-ID field did not contain a valid message identifier.",
        ))

    def field_value(name: str) -> str | None:
        values = _header_values(fields, name)
        return values[0][:512] if values else None

    content_type = field_value("content-type")
    content_type_details: dict[str, Any] = {}
    if content_type:
        if not re.match(r"\s*[^\s;/]+/[^\s;/]+", content_type):
            indicators.append(Indicator(
                code="MALFORMED_CONTENT_TYPE",
                severity="low",
                explanation="The Content-Type field is not a valid MIME type/subtype.",
            ))
        else:
            message = Message()
            message["Content-Type"] = content_type
            content_type_details = {
                "mime_type": message.get_content_type(),
                "parameters": [
                    [str(key), str(value)[:200] if value is not None else ""]
                    for key, value in (message.get_params() or [])[1:]
                    if key
                ],
            }
    content_disposition_value = field_value("content-disposition")
    content_disposition: dict[str, Any] | None = None
    if content_disposition_value:
        message = Message()
        message["Content-Disposition"] = content_disposition_value
        content_disposition = {
            "type": message.get_content_disposition() or "unknown",
            "filename": (message.get_filename() or "")[:500],
        }
    metadata = {
        "date": date_iso,
        "date_status": date_status,
        "message_id": message_id,
        "message_id_status": "parsed" if message_id_valid else (
            "malformed" if message_ids else "missing"
        ),
        "in_reply_to_count": len(in_reply_to_values),
        "in_reply_to": in_reply_to_ids,
        "references_count": len(references_values),
        "references": reference_ids,
        "resent_date": resent_date,
        "resent_date_status": resent_date_status,
        "resent_message_id": resent_message_ids,
        "mime_version": field_value("mime-version"),
        "content_type": content_type_details,
        "content_transfer_encoding": field_value("content-transfer-encoding"),
        "content_disposition": content_disposition,
        "user_agent": field_value("user-agent"),
        "x_mailer": field_value("x-mailer"),
        "field_counts": {
            name: field_counts.get(name, 0)
            for name in (
                "date", "message-id", "in-reply-to", "references", "mime-version",
                "content-type", "content-transfer-encoding", "content-disposition",
                "user-agent", "x-mailer",
            )
        },
    }
    return metadata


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
    fields, limited, malformed_lines = unfold_headers(raw)
    field_counts = Counter(name for name, _ in fields)
    auth_records = _parse_auth_results(fields, settings)
    spf_reports: list[dict[str, Any]] = []
    dkim_reports: list[dict[str, Any]] = []
    dmarc_reports: list[dict[str, Any]] = []
    indicators: list[Indicator] = []
    for record in auth_records:
        if record.malformed:
            indicators.append(Indicator(
                code="MALFORMED_AUTHENTICATION_RESULTS",
                severity="medium",
                explanation="An Authentication-Results field contained a missing or malformed service ID or clause.",
                evidence={"source": record.source},
            ))
        for method in record.methods:
            report = {
                "result": method.result,
                "status": method.status,
                "authserv_id": record.authserv_id,
                "source": record.source,
                "version": record.version,
                "method_version": method.method_version,
                "properties": method.properties,
                "reason": method.reason,
                "report_state": method.report_state,
                "independently_verified": False,
            }
            reported_client_ip = (
                method.properties.get("smtp.client-ip")
                or method.properties.get("client-ip")
            )
            if method.method == "spf" and reported_client_ip:
                report["client_ip_classification"] = _ip_status(reported_client_ip)
            if method.method == "spf":
                spf_reports.append(report)
            elif method.method == "dkim":
                dkim_reports.append(report)
            elif method.method == "dmarc":
                dmarc_reports.append(report)

    received_spf = _parse_received_spf(fields, settings)
    for report in received_spf:
        client_ip = report["properties"].get("client-ip")
        if client_ip:
            report["client_ip_classification"] = _ip_status(client_ip)
    spf_reports.extend(received_spf)
    dkim_signatures = _parse_dkim_signatures(fields)
    received_hops = _parse_received(fields, settings)
    received_timestamps = [
        datetime.fromisoformat(hop["timestamp"])
        for hop in received_hops
        if hop["timestamp"]
    ]
    if any(
        previous.utcoffset() is not None
        and following.utcoffset() is not None
        and previous < following
        for previous, following in zip(received_timestamps, received_timestamps[1:])
    ):
        indicators.append(Indicator(
            code="RECEIVED_HOP_TIME_ORDER",
            severity="low",
            explanation="Received timestamps do not follow the expected newest-first header order.",
        ))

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
        conflicting_singletons = [
            name for name in duplicate_singletons
            if len({value.strip().lower() for value in _header_values(fields, name)}) > 1
        ]
        if conflicting_singletons:
            indicators.append(Indicator(
                code="CONFLICTING_SINGLETON_HEADER_VALUES",
                severity="medium",
                explanation="Duplicate singleton fields contain different values.",
                evidence={"fields": conflicting_singletons},
            ))
    addresses, addressing = _addressing_details(fields, field_counts, indicators)
    metadata = _message_metadata(fields, field_counts, indicators)
    if received_hops and metadata.get("date"):
        first_received = next(
            (hop["timestamp"] for hop in received_hops if hop["timestamp"]),
            None,
        )
        if first_received:
            date_time = datetime.fromisoformat(metadata["date"])
            received_time = datetime.fromisoformat(first_received)
            if (
                date_time.utcoffset() is not None
                and received_time.utcoffset() is not None
                and date_time > received_time + timedelta(days=1)
            ):
                indicators.append(Indicator(
                    code="DATE_AFTER_RECEIVED",
                    severity="low",
                    explanation="The Date field is more than one day later than the first Received timestamp; clock skew or forged dates are possible.",
                ))
    resent_fields = {
        name: count for name, count in field_counts.items() if name.startswith("resent-")
    }
    addressing["resent_field_counts"] = resent_fields
    identity: dict[str, Any] = {
        "addresses": addresses,
        "date": metadata["date"],
        "message_id": metadata["message_id"],
        "in_reply_to_count": metadata["in_reply_to_count"],
        "references_count": metadata["references_count"],
        "resent_from": addressing["identity_fields"].get("resent-from", {}).get(
            "normalized_values", []
        ),
        "resent_sender": addressing["identity_fields"].get("resent-sender", {}).get(
            "normalized_values", []
        ),
        "resent_date_count": field_counts.get("resent-date", 0),
        "resent_message_id_count": field_counts.get("resent-message-id", 0),
        "recipient_field_counts": {
            name.replace("-", "_"): value["field_count"]
            for name, value in addressing["recipient_fields"].items()
        },
    }

    if malformed_lines:
        indicators.append(Indicator(
            code="MALFORMED_HEADER_LINES",
            severity="medium",
            explanation="One or more header lines were malformed or were not valid continuations.",
            evidence={"line_count": malformed_lines},
        ))
    for hop_index, hop in enumerate(received_hops, start=1):
        if hop["malformed"]:
            indicators.append(Indicator(
                code="MALFORMED_RECEIVED_FIELD",
                severity="low",
                explanation="A Received field did not contain a parseable receiving host and route details.",
                evidence={"hop": hop_index},
            ))
        if hop["timestamp_status"] == "malformed":
            indicators.append(Indicator(
                code="MALFORMED_RECEIVED_DATE",
                severity="low",
                explanation="A Received field contained an invalid date.",
                evidence={"hop": hop_index},
            ))
        if any(ip["status"] == "malformed" for ip in hop["ip_addresses"]):
            indicators.append(Indicator(
                code="MALFORMED_RECEIVED_IP",
                severity="medium",
                explanation="A Received field contained an IP-like value that is not a valid address.",
                evidence={"hop": hop_index},
            ))
    for method, reports in (
        ("SPF", spf_reports),
        ("DKIM", dkim_reports),
        ("DMARC", dmarc_reports),
    ):
        reported_values = {
            report["result"] for report in reports if report["result"] != "unknown"
        }
        if len(reported_values) > 1:
            indicators.append(Indicator(
                code=f"CONFLICTING_{method}_REPORTS",
                severity="medium",
                explanation=f"Different {method} results were reported by one or more headers; these are claims, not independent verification.",
                evidence={"report_count": len(reports)},
            ))

    limitations = [
        "SPF was not independently verified: authoritative SMTP client IP, envelope MAIL FROM or HELO, and DNS evaluation inputs are unavailable.",
        "DKIM was not independently verified: the exact complete signed message, canonicalization and signature checks, and selector DNS public key are unavailable.",
        "DMARC was not independently evaluated: validated From identity, independently authenticated aligned SPF/DKIM identifiers, and applicable DNS policy are unavailable.",
        "ARC was not independently verified: the complete ordered chain, exact message data, DNS keys, and cryptographic signatures were not validated.",
        "Received fields are untrusted routing claims; no reverse DNS or geolocation was performed.",
        "Recipient values and full raw Received fields are omitted from the response.",
        "Domain comparisons use normalized exact domains only; no public-suffix organizational-domain or Unicode-confusable algorithm is used.",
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
        verification_status="not_performed",
    )
    dkim = DKIMAnalysis(
        status=dkim_status if dkim_reports else "not_available",
        signatures=dkim_signatures,
        reported_results=dkim_reports,
        independently_verified=False,
        verification_status="not_performed",
    )
    dmarc = DMARCAnalysis(
        status=dmarc_status,
        result=_reported_result(dmarc_reports),
        reported_results=dmarc_reports,
        independently_verified=False,
        verification_status="not_performed",
    )
    arc = _parse_arc(fields, settings)
    limitations.extend(arc.limitations)
    if _parse_provider_signals(fields, settings)["signals"]:
        indicators.append(Indicator(
            code="PROVIDER_HEADER_CONTEXT",
            severity="info",
            explanation=(
                "Provider-specific headers are contextual signals only and are not authentication evidence."
            ),
        ))
    return HeaderAnalysis(
        status="partial" if limited or malformed_lines or not fields else "completed",
        headers_present=bool(fields),
        authentication_results=auth_records,
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        arc=arc,
        normalized_identity=identity,
        addressing=addressing,
        message_metadata=metadata,
        received_hops=received_hops,
        provider_signals=_parse_provider_signals(fields, settings),
        indicators=indicators,
        summary=(
            "Available internet headers were parsed. "
            "SPF/DKIM/DMARC/ARC were not independently verified unless explicitly marked as verified."
            if fields
            else "Supplied internet header data contained no parseable fields."
            if raw
            else "No internet headers were available to parse. Authentication was not independently verified."
        ),
        limitations=list(dict.fromkeys(limitations)),
    )
