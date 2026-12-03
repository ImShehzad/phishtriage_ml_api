import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import app
from app.schemas.analysis import EmailAnalysisRequest
from app.services.analysis_service import analyze_email
from app.services.header_analysis import analyze_headers
from app.services.model_service import ModelService


def settings(**overrides):
    values = {
        "model_dir": None,
        "cors_origins": ("https://localhost:3000",),
        "trusted_auth_servers": frozenset(),
        "trusted_receiving_hops": frozenset(),
        "auth_results_provenance_established": False,
        "received_hops_provenance_established": False,
        "microsoft_headers_provenance_established": False,
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_authentication_results_trust_requires_operator_provenance():
    raw = (
        "Authentication-Results: mx.example; spf=pass smtp.mailfrom=sender@example.com; "
        "dkim=pass header.d=example.com; dmarc=pass header.from=example.com\r\n"
    )
    trusted_settings = settings(
        trusted_auth_servers=frozenset({"mx.example"}),
        auth_results_provenance_established=True,
    )
    trusted = analyze_headers(raw, trusted_settings)
    assert trusted.spf.status == "trusted_report"
    assert trusted.spf.result == "pass"
    assert trusted.dkim.reported_results[0]["status"] == "trusted_report"
    assert trusted.dmarc.result == "pass"
    assert trusted.dmarc.independently_verified is False

    forged_settings = settings(
        trusted_auth_servers=frozenset({"mx.example"}),
        auth_results_provenance_established=False,
    )
    forged = analyze_headers(raw.replace("mx.example", "forged.example"), forged_settings)
    assert forged.spf.status == "untrusted_report"
    assert forged.spf.result == "pass"
    assert forged.spf.independently_verified is False


def test_authserv_exact_match_and_empty_trust_list():
    raw = "Authentication-Results: mx.example.attacker; spf=pass"
    result = analyze_headers(
        raw,
        settings(
            trusted_auth_servers=frozenset({"mx.example"}),
            auth_results_provenance_established=True,
        ),
    )
    assert result.spf.status == "untrusted_report"
    assert analyze_headers(
        raw.replace("mx.example.attacker", "mx.example"),
        settings(trusted_auth_servers=frozenset(), auth_results_provenance_established=True),
    ).spf.status == "untrusted_report"


def test_authentication_results_parse_authserv_and_method_clauses_independently():
    raw = (
        "Authentication-Results: mx.example (edge; trusted); "
        'spf=pass reason="policy; accepted" smtp.mailfrom="sender;tag@example.com"; '
        "dkim=pass header.d=sign.example header.s=selector header.a=rsa-sha256; "
        r'x-custom=unregistered reason="future \"result\""'
        "\r\n"
        "Authentication-Results: mx.example;\r\n"
        " dmarc=pass header.from=example.com policy.dmarc=none\r\n"
    )
    parsed = analyze_headers(
        raw,
        settings(
            trusted_auth_servers=frozenset({"mx.example"}),
            auth_results_provenance_established=True,
        ),
    )

    assert len(parsed.authentication_results) == 2
    first, second = parsed.authentication_results
    assert first.authserv_id == "mx.example"
    assert first.status == "trusted_report"
    assert [(method.method, method.result) for method in first.methods] == [
        ("spf", "pass"),
        ("dkim", "pass"),
        ("x-custom", "unknown"),
    ]
    assert first.methods[0].reason == "policy; accepted"
    assert first.methods[0].properties == {"smtp.mailfrom": "sender;tag@example.com"}
    assert first.methods[1].properties == {
        "header.d": "sign.example",
        "header.s": "selector",
        "header.a": "rsa-sha256",
    }
    assert first.methods[2].reason == 'future "result"'
    assert second.authserv_id == "mx.example"
    assert second.methods[0].method == "dmarc"
    assert second.methods[0].properties == {
        "header.from": "example.com",
        "policy.dmarc": "none",
    }
    assert parsed.spf.reported_results[0]["authserv_id"] == "mx.example"
    assert parsed.dkim.reported_results[0]["authserv_id"] == "mx.example"
    assert parsed.dmarc.reported_results[0]["authserv_id"] == "mx.example"


def test_authserv_version_and_duplicate_authentication_results_are_distinct():
    raw = (
        "Authentication-Results: MX.EXAMPLE. 1; spf=pass smtp.mailfrom=example.com\r\n"
        "Authentication-Results: other.example; spf=fail smtp.mailfrom=other.example\r\n"
        "Authentication-Results: mx.example;\r\n"
        "\tdkim=pass header.d=example.com header.s=one\r\n"
    )
    parsed = analyze_headers(
        raw,
        settings(
            trusted_auth_servers=frozenset({"mx.example"}),
            auth_results_provenance_established=True,
        ),
    )

    assert len(parsed.authentication_results) == 3
    assert parsed.authentication_results[0].authserv_id == "mx.example"
    assert parsed.authentication_results[0].version == "1"
    assert parsed.authentication_results[0].methods[0].status == "trusted_report"
    assert parsed.authentication_results[1].authserv_id == "other.example"
    assert parsed.authentication_results[2].authserv_id == "mx.example"
    assert parsed.authentication_results[2].methods[0].status == "trusted_report"
    assert [item["result"] for item in parsed.spf.reported_results] == ["pass", "fail"]
    assert parsed.spf.result == "conflicting"
    assert any(item.code == "CONFLICTING_SPF_REPORTS" for item in parsed.indicators)


def test_spf_clause_cannot_become_authserv_id_for_dkim_or_dmarc():
    parsed = analyze_headers(
        "Authentication-Results: spf=pass smtp.mailfrom=sender@example.com; "
        "dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
        settings(
            trusted_auth_servers=frozenset({"mx.example"}),
            auth_results_provenance_established=True,
        ),
    )

    report = parsed.authentication_results[0]
    assert report.authserv_id == ""
    assert report.status == "unknown"
    assert report.malformed is True
    assert [method.method for method in report.methods] == ["spf", "dkim", "dmarc"]
    assert all(method.status == "unknown" for method in report.methods)
    assert parsed.spf.reported_results[0]["authserv_id"] == ""
    assert parsed.dkim.reported_results[0]["authserv_id"] == ""
    assert parsed.dmarc.reported_results[0]["authserv_id"] == ""


def test_method_versions_are_retained_without_changing_method_identity():
    parsed = analyze_headers(
        "Authentication-Results: mx.example; spf/1=pass smtp.mailfrom=sender@example.com",
        settings(),
    )
    method = parsed.authentication_results[0].methods[0]
    assert method.method == "spf"
    assert method.method_version == "1"
    assert parsed.spf.reported_results[0]["method_version"] == "1"


@pytest.mark.parametrize("clause", ["spf=pass!", "spf=pass invalid-tail"])
def test_malformed_authentication_clause_cannot_report_a_pass(clause):
    parsed = analyze_headers(
        f"Authentication-Results: mx.example; {clause}",
        settings(
            trusted_auth_servers=frozenset({"mx.example"}),
            auth_results_provenance_established=True,
        ),
    )

    assert parsed.spf.result == "unknown"
    assert parsed.spf.reported_results[0]["result"] == "unknown"
    assert parsed.authentication_results[0].malformed is True


@pytest.mark.parametrize(
    "header",
    [
        "Authentication-Results: spf=pass",
        "Authentication-Results: invalid authserv; spf=pass",
    ],
)
def test_missing_or_malformed_authserv_is_unknown(header):
    parsed = analyze_headers(
        header,
        settings(
            trusted_auth_servers=frozenset({"mx.example"}),
            auth_results_provenance_established=True,
        ),
    )
    report = parsed.authentication_results[0]
    assert report.status == "unknown"
    assert report.authserv_id == ""
    assert report.malformed is True
    assert parsed.spf.status == "unknown"
    assert parsed.spf.reported_results[0]["status"] == "unknown"


def test_untrusted_authentication_pass_does_not_change_risk_assessment():
    class BenignModel:
        loaded = True

        def predict(self, subject, body):
            return "BENIGN", -1.0

    baseline = analyze_email(
        EmailAnalysisRequest(subject="Notice", body="Text"),
        BenignModel(),
        settings(),
    )
    with_untrusted_pass = analyze_email(
        EmailAnalysisRequest(
            subject="Notice",
            body="Text",
            headers="Authentication-Results: forged.example; spf=pass",
        ),
        BenignModel(),
        settings(),
    )

    assert baseline.risk_level == with_untrusted_pass.risk_level == "LOW"
    assert baseline.verdict == with_untrusted_pass.verdict == "no_obvious_signals"
    assert with_untrusted_pass.header_analysis.spf.status == "untrusted_report"
    assert "not a guarantee of safety" in with_untrusted_pass.summary
    assert "Message classification" in with_untrusted_pass.checks_performed
    assert any("not independently verified" in item for item in with_untrusted_pass.checks_not_performed)


def test_metadata_only_attachments_are_never_reported_as_scanned():
    result = analyze_email(
        EmailAnalysisRequest(
            subject="Notice",
            body="No link",
            attachments=[{"name": "report.pdf", "size": 20, "content_type": "application/pdf"}],
        ),
        None,
        settings(),
    )

    attachment = result.attachment_findings[0]
    assert attachment.status == "metadata_only"
    assert "not scanned" in attachment.reasons[0]
    assert any("contents were not scanned" in item for item in result.checks_performed)
    assert "Attachment contents were not downloaded or scanned." in result.checks_not_performed
    assert "Attachment contents were not downloaded or scanned." in result.limitations


@pytest.mark.parametrize(
    "spf_result",
    ["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"],
)
def test_spf_reported_results_remain_reported(spf_result):
    parsed = analyze_headers(
        f"Authentication-Results: unauthenticated.example; spf={spf_result} smtp.helo=mail.example",
        settings(),
    )
    assert parsed.spf.result == spf_result
    assert parsed.spf.status == "untrusted_report"
    assert parsed.spf.independently_verified is False


def test_dkim_multiple_signatures_conflicts_and_no_verification():
    parsed = analyze_headers(
        "Authentication-Results: mx.example; dkim=pass header.d=example.com; "
        "dkim=fail header.d=other.example\r\n"
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=example.com; s=one; h=from; bh=abc; b=sig\r\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=other.example; s=two\r\n",
        settings(),
    )
    assert len(parsed.dkim.signatures) == 2
    assert parsed.dkim.signatures[0].tags["s"] == "one"
    assert parsed.dkim.signatures[0].status == "not_available"
    assert [item["result"] for item in parsed.dkim.reported_results] == ["pass", "fail"]
    assert parsed.dkim.independently_verified is False


def test_received_spf_duplicate_fields_identity_and_privacy():
    parsed = analyze_headers(
        "From: Sender <sender@example.com>\r\n"
        "From: Duplicate <dupe@example.net>\r\n"
        "Sender: Relay <relay@relay.example>\r\n"
        "Reply-To: Help <help@elsewhere.example>\r\n"
        "Return-Path: <bounce@return.example>\r\n"
        "Authentication-Results: mx.example; spf=pass smtp.rcptto=private-recipient@example.com\r\n"
        "Received-SPF: softfail receiver=mx.example client-ip=203.0.113.8 envelope-from=return@example.org helo=sender.example\r\n"
        "Received: from sender.example (203.0.113.8)\r\n"
        " by mx.example with ESMTP id trace-1 for <private-recipient@example.com>; Tue, 1 Jan 2024 10:00:00 +0000\r\n"
        "To: Private <private-recipient@example.com>\r\n",
        settings(
            trusted_auth_servers=frozenset({"mx.example"}),
            trusted_receiving_hops=frozenset({"mx.example"}),
            auth_results_provenance_established=True,
            received_hops_provenance_established=True,
        ),
    )
    assert parsed.spf.received_spf[0]["result"] == "softfail"
    assert "smtp.rcptto" not in str(parsed.model_dump())
    assert parsed.received_hops[0]["trust"] == "trusted_report"
    assert "private-recipient" not in str(parsed.model_dump())
    assert any(item.code == "DUPLICATE_SINGLETON_HEADERS" for item in parsed.analysis_quality)
    assert any(item.code == "SENDER_FROM_DOMAIN_MISMATCH" for item in parsed.indicators)
    assert any(item.code == "REPLY_TO_FROM_DOMAIN_MISMATCH" for item in parsed.indicators)
    assert any(item.code == "RETURN_PATH_FROM_DOMAIN_MISMATCH" for item in parsed.indicators)
    assert "raw" not in parsed.received_hops[0]


def test_received_hop_is_not_trusted_without_provenance_configuration():
    parsed = analyze_headers(
        "Received: from sender.example by mx.example with ESMTP; "
        "Tue, 1 Jan 2024 10:00:00 +0000",
        settings(trusted_receiving_hops=frozenset({"mx.example"})),
    )
    assert parsed.received_hops[0]["trust"] == "untrusted_report"


def test_identity_recipient_counts_metadata_and_received_ip_classification():
    parsed = analyze_headers(
        "From: Sender <sender@example.com>\r\n"
        "Reply-To: Support <help@elsewhere.example>\r\n"
        "To: Private <private@example.net>\r\n"
        "Cc: Other <other@example.org>\r\n"
        "Bcc: Hidden <hidden@example.org>\r\n"
        "Delivered-To: private@example.net\r\n"
        "X-Original-To: private@example.net\r\n"
        "Resent-From: Relay <relay@example.org>\r\n"
        "Resent-To: private@example.net\r\n"
        "Resent-Date: Fri, 21 Nov 1997 09:55:06 -0600\r\n"
        "Resent-Message-ID: <resent@example.com>\r\n"
        "Date: Fri, 21 Nov 1997 09:55:06 -0600\r\n"
        "Message-ID: <message@example.com>\r\n"
        "In-Reply-To: <previous@example.com>\r\n"
        "References: <one@example.com> <two@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "Content-Transfer-Encoding: quoted-printable\r\n"
        'Content-Disposition: inline; filename="body.txt"\r\n'
        "User-Agent: Example Mailer\r\n"
        "X-Mailer: Example Client\r\n"
        "Received: from sender.example (10.2.3.4) by mx.example with ESMTP id trace-1 for <private@example.net>; Fri, 21 Nov 1997 16:00:00 +0000\r\n"
        "Received: from mx.example (203.0.113.8) by final.example with ESMTP id trace-2; Fri, 21 Nov 1997 16:01:00 +0000\r\n",
        settings(
            trusted_receiving_hops=frozenset({"mx.example"}),
            received_hops_provenance_established=True,
        ),
    )

    assert parsed.message_metadata["date_status"] == "parsed"
    assert parsed.message_metadata["message_id_status"] == "parsed"
    assert parsed.message_metadata["resent_date_status"] == "parsed"
    assert parsed.message_metadata["resent_message_id"] == ["<resent@example.com>"]
    assert parsed.message_metadata["content_type"]["mime_type"] == "text/plain"
    assert parsed.message_metadata["content_transfer_encoding"] == "quoted-printable"
    assert parsed.message_metadata["user_agent"] == "Example Mailer"
    assert parsed.normalized_identity["addresses"]["reply_to"]["domain"] == "elsewhere.example"
    assert parsed.normalized_identity["resent_from"][0]["domain"] == "example.org"
    assert "relay@" not in str(parsed.normalized_identity)
    assert parsed.addressing["recipient_fields"]["to"]["mailbox_count"] == 1
    assert parsed.addressing["recipient_fields"]["bcc"]["field_count"] == 1
    assert parsed.received_hops[0]["recipient_routing_present"] is True
    assert parsed.received_hops[0]["ip_addresses"][0]["status"] == "private"
    assert parsed.message_metadata["in_reply_to"] == ["<previous@example.com>"]
    assert parsed.message_metadata["references"] == [
        "<one@example.com>",
        "<two@example.com>",
    ]
    assert parsed.received_hops[1]["ip_addresses"][0]["status"] == "reserved"
    assert parsed.received_hops[0]["trust"] == "trusted_report"
    assert parsed.received_hops[1]["trust"] == "untrusted_report"
    serialized = str(parsed.model_dump())
    assert "private@example.net" not in serialized
    assert "hidden@example.org" not in serialized


def test_microsoft_fields_are_contextual_and_default_untrusted():
    parsed = analyze_headers(
        "X-MS-Exchange-Organization-SCL: 5\r\n"
        "X-MS-Exchange-Organization-AuthAs: Anonymous\r\n"
        "X-MS-Exchange-Organization-AuthSource: edge.example\r\n"
        "X-MS-Exchange-Organization-Network-Message-Id: trace-id\r\n"
        "X-MS-Exchange-Cross-Tenant-Id: tenant-id\r\n"
        "X-Microsoft-Antispam: BCL:7; PCL:4\r\n",
        settings(),
    )
    assert parsed.provider_signals["status"] == "untrusted_report"
    assert parsed.provider_signals["signals"]["AuthAs"] == ["Anonymous"]
    assert parsed.provider_signals["signals"]["AuthSource"] == ["edge.example"]
    assert parsed.provider_signals["signals"]["network_message_id"] == ["trace-id"]
    assert parsed.provider_signals["signals"]["CrossTenantId"] == ["tenant-id"]
    assert parsed.provider_signals["signals"]["BCL"] == ["7"]
    assert parsed.provider_signals["signals"]["PCL"] == ["4"]


def test_arc_provider_fields_and_no_policy_lookup():
    parsed = analyze_headers(
        "ARC-Authentication-Results: i=1; mx.example; dmarc=pass\r\n"
        "ARC-Message-Signature: i=1; a=rsa-sha256; d=example.com; s=arc\r\n"
        "ARC-Seal: i=1; a=rsa-sha256; d=example.com; s=arc\r\n"
        "X-MS-Exchange-Organization-SCL: 5\r\n"
        "X-Microsoft-Antispam: BCL:7; rules\r\n",
        settings(),
    )
    assert parsed.arc.present is True
    assert parsed.arc.status == "unknown"
    assert parsed.dmarc.result == "missing"
    assert parsed.dmarc.policy is None
    assert parsed.dmarc.independently_verified is False
    assert parsed.arc.chain[0]["authentication_results"]["reported_results"][0]["result"] == "pass"
    assert parsed.provider_signals["status"] == "untrusted_report"
    assert parsed.provider_signals["signals"]["BCL"] == ["7"]


def test_malformed_and_oversized_headers_are_partial():
    result = analyze_headers(
        "From: invalid\r\nDate: not-a-date\r\nMessage-ID: broken\r\n" + ("Z" * 270_000),
        settings(),
    )
    quality_codes = {warning.code for warning in result.analysis_quality}
    assert result.status == "partial"
    assert {"MALFORMED_FROM", "MALFORMED_DATE", "MALFORMED_MESSAGE_ID"} <= quality_codes
    assert any("size or field limit" in limitation for limitation in result.limitations)


def test_missing_headers_return_unknown_not_pass():
    result = analyze_headers("", settings())
    assert result.status == "partial"
    assert result.spf.result == "missing"
    assert result.spf.status == "not_available"
    assert result.dkim.status == "not_available"
    assert result.dmarc.result == "missing"
    assert result.dmarc.status == "not_available"
    assert result.arc.status == "not_available"


def test_missing_model_artifacts_are_explicit(tmp_path):
    service = ModelService(tmp_path)
    with pytest.raises(FileNotFoundError):
        service.load()
    assert service.loaded is False


def test_combined_api_response_and_model_details_are_private(client):
    response = client.post(
        "/api/v1/analyze/email",
        json={
            "subject": "Notice",
            "body": "Please review https://example.com",
            "sender": "sender@example.com",
            "headers": "From: sender@example.com\r\nAuthentication-Results: forged.example; spf=pass",
            "attachments": [{"name": "report.pdf", "size": 20, "content_type": "application/pdf"}],
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] in {"suspicious", "review", "no_obvious_signals", "unknown"}
    assert "risk_level" in data
    assert data["ml_classification"]["status"] == "completed"
    assert data["url_analysis"]["url_count"] == 1
    assert data["header_analysis"]["spf"]["status"] == "untrusted_report"
    assert "Available internet headers were parsed." in data["checks_performed"]
    assert "not independently verified" in " ".join(
        data["checks_not_performed"][:4]
    ).lower()
    assert "DMARC was not independently evaluated" in " ".join(
        data["checks_not_performed"]
    )
    assert data["attachment_findings"][0]["filename"] == "report.pdf"
    public_json = response.text.lower()
    assert "tf-idf" not in public_json
    assert "linear svm" not in public_json
    assert "decision_score" not in public_json
    assert "model_path" not in public_json


def test_versioned_headers_health_and_compatibility_contracts(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {
        "status": "healthy",
        "model_loaded": True,
        "scanner_configured": False,
        "scanner_available": False,
        "scanner_provider": None,
    }
    loaded_service = app.state.model_service
    app.state.model_service = None
    try:
        degraded = client.get("/health")
        assert degraded.json() == {
            "status": "degraded",
            "model_loaded": False,
            "scanner_configured": False,
            "scanner_available": False,
            "scanner_provider": None,
        }
    finally:
        app.state.model_service = loaded_service

    headers = client.post(
        "/api/v1/analyze/headers",
        json={"headers": "Authentication-Results: fake.example; spf=pass"},
    )
    assert headers.status_code == 200
    assert headers.json()["spf"]["status"] == "untrusted_report"
    assert headers.json()["summary"].startswith(
        "Available internet headers were parsed. "
        "SPF/DKIM/DMARC/ARC were not independently verified unless explicitly marked as verified."
    )
    assert "Some identity fields were missing; review the analysis quality warnings." in (
        headers.json()["summary"]
    )
    oversized = client.post(
        "/api/v1/analyze/headers",
        json={"headers": "X-Test: " + ("private-marker" * 20_000)},
    )
    assert oversized.status_code == 422
    assert "private-marker" not in oversized.text
    compatibility = client.post("/predict", json={"subject": "Hi", "body": "Text"})
    assert compatibility.status_code == 200
    assert "model" not in compatibility.json()
    assert "decision_score" not in compatibility.json()
    text = client.post("/predict-text", content="Text", headers={"Content-Type": "text/plain"})
    assert text.status_code == 200


def test_combined_analysis_without_model_is_explicit():
    result = analyze_email(
        EmailAnalysisRequest(subject="Example", body="A message"),
        None,
        settings(),
    )
    assert result.status == "partial"
    assert result.ml_classification.status == "not_available"
    assert result.ml_classification.prediction is None


def test_review_summary_does_not_invent_url_or_attachment_signals():
    class BorderlineBenignModel:
        loaded = True

        def predict(self, subject, body):
            return "BENIGN", 0.0

    result = analyze_email(
        EmailAnalysisRequest(subject="Notice", body="Text"),
        BorderlineBenignModel(),
        settings(),
    )
    assert result.risk_level == "MEDIUM"
    assert "URL or attachment indicators" not in result.summary


def test_received_id_is_kept_separate_from_ip_addresses():
    parsed = analyze_headers(
        "Received: from sender.example by mx.example with ESMTP "
        "id 15.21.451.5; Tue, 1 Jan 2024 10:00:00 +0000",
        settings(),
    )

    hop = parsed.received_hops[0]
    assert hop["id"] == "15.21.451.5"
    assert hop["ip_addresses"] == []
    assert not any(item.code == "MALFORMED_RECEIVED_IP" for item in parsed.indicators)
    assert not any(item.code == "MALFORMED_RECEIVED_IP" for item in parsed.analysis_quality)


@pytest.mark.parametrize(
    ("route", "expected_ip"),
    [
        ("from 203.0.113.8 by mx.example", "203.0.113.8"),
        ("from relay.example (IPv6:2001:db8::8) by mx.example", "2001:db8::8"),
        ("from relay.example by [IPv6:2001:db8::2]", "2001:db8::2"),
    ],
)
def test_received_address_positions_parse_ipv4_and_ipv6(route, expected_ip):
    parsed = analyze_headers(
        f"Received: {route} with ESMTP id trace-1; "
        "Tue, 1 Jan 2024 10:00:00 +0000",
        settings(),
    )

    assert [item["address"] for item in parsed.received_hops[0]["ip_addresses"]] == [
        expected_ip
    ]
    assert parsed.received_hops[0]["ip_addresses"][0]["status"] == "reserved"


def test_invalid_received_address_is_a_quality_warning_not_a_threat_indicator():
    parsed = analyze_headers(
        "Received: from 999.1.2.3 by mx.example with ESMTP id trace-1; "
        "Tue, 1 Jan 2024 10:00:00 +0000",
        settings(),
    )

    assert parsed.received_hops[0]["ip_addresses"] == [
        {"address": "999.1.2.3", "status": "malformed"}
    ]
    assert any(item.code == "MALFORMED_RECEIVED_IP" for item in parsed.analysis_quality)
    assert not any(item.code == "MALFORMED_RECEIVED_IP" for item in parsed.indicators)


def test_received_identifiers_versions_and_recipient_values_are_not_ip_candidates():
    parsed = analyze_headers(
        "Received: from relay-v1.2.3.4.example by mx.example "
        "with ESMTP/1.2.3.4 id mail-v1.2.3.4 for <private@example.com>; "
        "Tue, 1 Jan 2024 10:00:00 +0000",
        settings(),
    )

    hop = parsed.received_hops[0]
    assert hop["from"] == "relay-v1.2.3.4.example"
    assert hop["by"] == "mx.example"
    assert hop["with"] == "ESMTP/1.2.3.4"
    assert hop["id"] == "mail-v1.2.3.4"
    assert hop["for"] == {"present": True, "recipient_values_omitted": True}
    assert hop["for_present"] is True
    assert hop["date"] == "Tue, 1 Jan 2024 10:00:00 +0000"
    assert hop["ip_addresses"] == []
    assert "private@example.com" not in str(parsed.model_dump())
    assert not any(item.code == "MALFORMED_RECEIVED_IP" for item in parsed.analysis_quality)


def test_sender_identity_comparisons_match_normalized_mailboxes():
    parsed = analyze_headers(
        "From: Person@EXAMPLE.com\r\n"
        "Sender: Person@example.com\r\n"
        "Reply-To: Person@example.com\r\n"
        "Return-Path: <Person@example.com>\r\n",
        settings(),
    )

    comparisons = {item.name: item for item in parsed.identity_comparisons}
    assert comparisons["From vs Sender"].state == "Match"
    assert comparisons["From vs Reply-To"].state == "Match"
    assert comparisons["From vs Return-Path"].state == "Match"
    assert comparisons["From vs Sender"].from_domain == "example.com"
    assert "Person@" not in str(comparisons)


def test_sender_identity_mismatch_is_a_review_indicator_not_proof():
    parsed = analyze_headers(
        "From: Person@example.com\r\n"
        "Sender: Assistant@example.com\r\n"
        "Reply-To: help@other.example\r\n"
        "Return-Path: <bounce@third.example>\r\n",
        settings(),
    )

    comparisons = {item.name: item for item in parsed.identity_comparisons}
    assert all(comparison.state == "Mismatch" for comparison in comparisons.values())
    assert all("not proof of phishing" in comparison.explanation.lower() for comparison in comparisons.values())

    exact_domain = analyze_headers(
        "From: Person@mail.example.com\r\n"
        "Sender: Person@other.example.com\r\n",
        settings(),
    )
    assert exact_domain.identity_comparisons[0].state == "Mismatch"


def test_sender_identity_comparisons_report_missing_fields():
    parsed = analyze_headers("From: Person@example.com\r\n", settings())

    comparisons = {item.name: item for item in parsed.identity_comparisons}
    assert comparisons["From vs Sender"].state == "Not present"
    assert comparisons["From vs Reply-To"].state == "Not present"
    assert comparisons["From vs Return-Path"].state == "Not present"


@pytest.mark.parametrize(
    "headers",
    [
        "From: malformed\r\nSender: person@example.com\r\n",
        "From: First <first@example.com>, Second <second@example.com>\r\n"
        "Sender: First <first@example.com>\r\n",
        "From: person@example.com\r\nReply-To: malformed\r\n",
    ],
)
def test_malformed_or_ambiguous_identity_comparisons_are_not_comparable(headers):
    parsed = analyze_headers(headers, settings())
    comparisons = {item.name: item for item in parsed.identity_comparisons}

    relevant = [
        comparison
        for comparison in comparisons.values()
        if comparison.name in {"From vs Sender", "From vs Reply-To"}
    ]
    assert any(comparison.state == "Not comparable" for comparison in relevant)


def test_parser_quality_warnings_do_not_raise_risk_and_are_explained():
    class BenignModel:
        loaded = True

        def predict(self, subject, body):
            return "BENIGN", -1.0

    baseline = analyze_email(
        EmailAnalysisRequest(subject="Notice", body="Text"),
        BenignModel(),
        settings(),
    )
    malformed = analyze_email(
        EmailAnalysisRequest(
            subject="Notice",
            body="Text",
            headers="From: malformed\r\ninvalid header line\r\n",
        ),
        BenignModel(),
        settings(),
    )

    quality_codes = {item.code for item in malformed.analysis_quality}
    threat_codes = {item.code for item in malformed.header_analysis.indicators}
    assert malformed.risk_level == baseline.risk_level == "LOW"
    assert "MALFORMED_FROM" in quality_codes
    assert "MALFORMED_HEADER_LINES" in quality_codes
    assert "MALFORMED_FROM" not in threat_codes
    assert "MALFORMED_HEADER_LINES" not in threat_codes
    assert "No strong threat indicators were found among the checks completed." in malformed.summary
    assert "Some header fields could not be interpreted; review the parsing warnings below." in malformed.summary
    assert "does not guarantee that the email is safe" in malformed.summary.lower()


def test_identity_comparisons_are_exposed_in_combined_api_response(client):
    response = client.post(
        "/api/v1/analyze/email",
        json={
            "subject": "Notice",
            "body": "Text",
            "headers": "From: person@example.com\r\nReply-To: help@other.example\r\n",
        },
    )

    assert response.status_code == 200
    comparisons = response.json()["identity_comparisons"]
    states = {item["name"]: item["state"] for item in comparisons}
    assert states["From vs Sender"] == "Not present"
    assert states["From vs Reply-To"] == "Mismatch"
    assert states["From vs Return-Path"] == "Not present"
    assert "person@" not in response.text


def test_combined_api_separates_parser_warnings_from_threat_indicators(client):
    response = client.post(
        "/api/v1/analyze/email",
        json={
            "subject": "Notice",
            "body": "Text",
            "headers": "From: malformed\r\n",
        },
    )

    assert response.status_code == 200
    data = response.json()
    quality_codes = {warning["code"] for warning in data["analysis_quality"]}
    indicator_codes = {
        indicator["code"] for indicator in data["header_analysis"]["indicators"]
    }
    assert "MALFORMED_FROM" in quality_codes
    assert "MALFORMED_FROM" not in indicator_codes
    assert "Some header fields could not be interpreted; review the parsing warnings below." in data["summary"]


def test_untrusted_and_unknown_authentication_reports_never_verify_or_reduce_risk():
    class BenignModel:
        loaded = True

        def predict(self, subject, body):
            return "BENIGN", -1.0

    baseline = analyze_email(
        EmailAnalysisRequest(subject="Notice", body="Text"),
        BenignModel(),
        settings(),
    )
    reported = analyze_email(
        EmailAnalysisRequest(
            subject="Notice",
            body="Text",
            headers=(
                "Authentication-Results: spf=pass\r\n"
                "Authentication-Results: unauthenticated.example; spf=pass\r\n"
                "Received-SPF: pass receiver=unknown.example\r\n"
                "ARC-Authentication-Results: i=1; unauthenticated.example; dkim=pass\r\n"
            ),
        ),
        BenignModel(),
        settings(),
    )

    assert reported.risk_level == baseline.risk_level == "LOW"
    assert reported.header_analysis.spf.result == "pass"
    assert reported.header_analysis.spf.status == "untrusted_report"
    assert reported.header_analysis.spf.independently_verified is False
    assert all(
        result["independently_verified"] is False
        for result in reported.header_analysis.spf.reported_results
    )
    assert all(
        result["status"] in {"unknown", "untrusted_report"}
        for result in reported.header_analysis.spf.reported_results
    )
    assert all(
        method.independently_verified is False
        and method.status in {"unknown", "untrusted_report"}
        for record in reported.header_analysis.authentication_results
        for method in record.methods
    )
    arc_report = reported.header_analysis.arc.chain[0]["authentication_results"]
    assert arc_report["reported_results"][0]["status"] == "untrusted_report"
    assert arc_report["reported_results"][0]["independently_verified"] is False
