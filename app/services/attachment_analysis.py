import hashlib
import re
import socket
import struct
import time
import unicodedata
import zipfile
from collections.abc import Callable
from io import BytesIO
from typing import Any, Literal, NamedTuple

from app.core.config import Settings
from app.schemas.analysis import AttachmentScanResult


SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".js", ".jse", ".ps1", ".py", ".sh", ".vbe", ".vbs", ".wsf",
}
EXECUTABLE_EXTENSIONS = {
    ".com", ".dll", ".exe", ".msi", ".scr",
}
OOXML_TYPES = {
    "word/document.xml": (
        "Word document",
        ".docx",
        ".docm",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.ms-word.document.macroenabled.12",
    ),
    "xl/workbook.xml": (
        "Excel workbook",
        ".xlsx",
        ".xlsm",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.ms-excel.sheet.macroenabled.12",
    ),
    "ppt/presentation.xml": (
        "PowerPoint presentation",
        ".pptx",
        ".pptm",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/vnd.ms-powerpoint.presentation.macroenabled.12",
    ),
}
PDF_ACTIVE_CONTENT = (
    b"/javascript",
    b"/js",
    b"/embeddedfile",
    b"/launch",
    b"/openaction",
)


class ScannerScanResult(NamedTuple):
    verdict: Literal[
        "clean",
        "no_known_threat_detected",
        "suspicious",
        "malicious",
    ]
    content_submitted: bool


class ScannerScanError(RuntimeError):
    def __init__(self, content_submitted: bool) -> None:
        super().__init__("The configured scanner could not complete the scan.")
        self.content_submitted = content_submitted


def sanitize_filename(filename: str) -> str:
    normalized = unicodedata.normalize("NFKC", filename or "").replace("\\", "/")
    basename = normalized.rsplit("/", 1)[-1]
    printable = "".join(
        character
        for character in basename
        if ord(character) >= 32 and ord(character) != 127
    ).strip(" .")
    return printable[:255] or "attachment"


def _file_type(data: bytes, filename: str) -> tuple[str, set[str], set[str]]:
    prefix = data[:32]
    lowered = data[: min(len(data), 2_000_000)].lower()
    extension = _extension(filename)

    if prefix.startswith(b"%PDF-"):
        return "PDF document", {".pdf"}, {"application/pdf"}
    if prefix.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image", {".png"}, {"image/png"}
    if prefix.startswith(b"\xff\xd8\xff"):
        return "JPEG image", {".jpg", ".jpeg"}, {"image/jpeg"}
    if prefix.startswith((b"GIF87a", b"GIF89a")):
        return "GIF image", {".gif"}, {"image/gif"}
    if prefix.startswith(b"PK\x03\x04") or prefix.startswith(b"PK\x05\x06"):
        try:
            with zipfile.ZipFile(BytesIO(data)) as archive:
                names = {name.lower() for name in archive.namelist()}
                macro_enabled = any(name.endswith("vbaproject.bin") for name in names)
                try:
                    content_types = archive.open("[Content_Types].xml").read(1_000_001).lower()
                    macro_enabled = macro_enabled or b"macroenabled.main+xml" in content_types
                except (KeyError, OSError, RuntimeError, zipfile.BadZipFile):
                    pass
                for content_path, details in OOXML_TYPES.items():
                    if content_path in names:
                        label, standard_extension, macro_extension, standard_mime, macro_mime = details
                        if macro_enabled:
                            return (
                                "Macro-enabled " + label.lower(),
                                {macro_extension},
                                {macro_mime},
                            )
                        return label, {standard_extension}, {standard_mime}
        except (OSError, zipfile.BadZipFile, RuntimeError):
            pass
        return "ZIP archive", {".zip"}, {"application/zip", "application/x-zip-compressed"}
    if prefix.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "Legacy Microsoft Office compound document", {".doc", ".xls", ".ppt"}, {
            "application/msword",
            "application/vnd.ms-excel",
            "application/vnd.ms-powerpoint",
        }
    if prefix.startswith(b"MZ"):
        return "Windows executable", {".exe", ".dll", ".scr", ".com"}, {
            "application/vnd.microsoft.portable-executable",
            "application/octet-stream",
        }
    if prefix.startswith(b"\x7fELF"):
        return "ELF executable", {".elf", ".so", ".bin"}, {"application/octet-stream"}
    if prefix.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip archive", {".7z"}, {"application/x-7z-compressed"}
    if prefix.startswith(b"Rar!\x1a\x07"):
        return "RAR archive", {".rar"}, {"application/vnd.rar", "application/x-rar-compressed"}
    if prefix.startswith(b"\x1f\x8b"):
        return "GZIP archive", {".gz", ".tgz"}, {"application/gzip", "application/x-gzip"}
    if len(data) >= 262 and data[257:262] == b"ustar":
        return "TAR archive", {".tar"}, {"application/x-tar"}
    if b"begin:vcalendar" in lowered:
        return "iCalendar document", {".ics"}, {"text/calendar", "application/ics"}
    if re.search(rb"(?im)^(from|subject|date|mime-version):[ \t]*", data[:8192]):
        return "RFC 5322 email message", {".eml"}, {"message/rfc822"}
    if extension in SCRIPT_EXTENSIONS or prefix.startswith(b"#!"):
        return "Script or source file", SCRIPT_EXTENSIONS, {
            "text/plain",
            "text/x-script",
            "application/octet-stream",
        }
    return "Unknown binary or data", set(), set()


def _extension(filename: str) -> str:
    return "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def _inspect_zip(
    data: bytes,
    depth: int,
    state: dict[str, Any],
    settings: Settings,
    findings: list[str],
) -> None:
    if depth > settings.attachment_archive_max_depth:
        findings.append("Archive nesting exceeded the configured depth limit.")
        return
    if time.monotonic() > state["deadline"]:
        findings.append("Archive inspection stopped at the configured time limit.")
        return
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            file_entries = [entry for entry in entries if not entry.is_dir()]
            if len(file_entries) + state["files"] > settings.attachment_archive_max_files:
                findings.append("Archive inspection stopped at the configured nested-file count limit.")
                return
            for entry in entries:
                if entry.is_dir():
                    continue
                if time.monotonic() > state["deadline"]:
                    findings.append("Archive inspection stopped at the configured time limit.")
                    return
                state["files"] += 1
                if entry.flag_bits & 0x1:
                    findings.append("An encrypted archive entry could not be inspected.")
                    continue
                remaining = settings.attachment_archive_max_expanded_bytes - state["expanded"]
                if entry.file_size > remaining:
                    findings.append("Archive inspection stopped at the expanded-size limit.")
                    return
                content = bytearray()
                try:
                    with archive.open(entry) as member:
                        while True:
                            if time.monotonic() > state["deadline"]:
                                findings.append("Archive inspection stopped at the configured time limit.")
                                return
                            chunk = member.read(min(65_536, remaining - len(content) + 1))
                            if not chunk:
                                break
                            content.extend(chunk)
                            if len(content) > remaining:
                                findings.append("Archive inspection stopped at the expanded-size limit.")
                                return
                except (OSError, RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile):
                    findings.append("An archive entry was malformed or could not be read.")
                    continue
                state["expanded"] += len(content)
                name = entry.filename.lower()
                suffix = _extension(name)
                if suffix in SCRIPT_EXTENSIONS | EXECUTABLE_EXTENSIONS:
                    findings.append("Archive contains a script or executable file.")
                if "vbaproject.bin" in name:
                    findings.append("Office macro content was found inside the archive.")
                if any(
                    marker in name
                    for marker in ("/activex/", "/externallinks/", "/embeddings/")
                ):
                    findings.append("Office active or embedded content was found inside the archive.")
                if suffix == ".pdf":
                    _inspect_pdf(bytes(content), findings)
                if bytes(content).startswith((b"PK\x03\x04", b"PK\x05\x06")):
                    _inspect_zip(bytes(content), depth + 1, state, settings, findings)
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError):
        findings.append("The archive is malformed and its contents could not be inspected.")


def _inspect_pdf(data: bytes, findings: list[str]) -> None:
    lowered = data.lower()
    if any(token in lowered for token in PDF_ACTIVE_CONTENT):
        findings.append("PDF contains JavaScript, an embedded file, or another active-content marker.")


def _static_findings(
    data: bytes,
    filename: str,
    detected_type: str,
    allowed_extensions: set[str],
    allowed_mimes: set[str],
    declared_mime_type: str,
    settings: Settings,
) -> list[str]:
    findings: list[str] = []
    extension = _extension(filename)
    if extension and allowed_extensions and extension not in allowed_extensions:
        findings.append(
            f"Filename extension {extension} does not match the detected {detected_type}."
        )

    declared_mime = (declared_mime_type or "").split(";", 1)[0].strip().lower()
    if (
        declared_mime
        and declared_mime not in {"application/octet-stream", "binary/octet-stream"}
        and allowed_mimes
        and declared_mime not in allowed_mimes
    ):
        findings.append(
            f"Declared MIME type {declared_mime} does not match the detected {detected_type}."
        )
    if detected_type in {"Windows executable", "ELF executable"} or extension in EXECUTABLE_EXTENSIONS:
        findings.append("Executable content or an executable filename was detected.")
    if detected_type == "Legacy Microsoft Office compound document":
        findings.append(
            "Legacy Office content can contain macros or embedded active content; static inspection is limited."
        )
    if detected_type == "Script or source file" or extension in SCRIPT_EXTENSIONS:
        findings.append("Script or source content can contain active code.")
    if detected_type == "PDF document":
        _inspect_pdf(data, findings)
    if (
        detected_type in {"Word document", "Excel workbook", "PowerPoint presentation", "ZIP archive"}
        or detected_type.startswith("Macro-enabled ")
    ):
        _inspect_zip(
            data,
            0,
            {
                "files": 0,
                "expanded": 0,
                "deadline": time.monotonic() + settings.attachment_archive_timeout_seconds,
            },
            settings,
            findings,
        )
    elif detected_type in {"7-Zip archive", "RAR archive", "GZIP archive", "TAR archive"}:
        findings.append(
            "Nested contents of this archive format are not inspected by static checks."
        )
    return list(dict.fromkeys(findings))


def scan_with_clamav(data: bytes, host: str, port: int, timeout: int) -> ScannerScanResult:
    content_submitted = False
    deadline = time.monotonic() + timeout
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            connection.settimeout(remaining)
            connection.sendall(b"zINSTREAM\0")
            for offset in range(0, len(data), 65_536):
                chunk = data[offset : offset + 65_536]
                content_submitted = True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                connection.settimeout(remaining)
                connection.sendall(struct.pack("!I", len(chunk)) + chunk)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            connection.settimeout(remaining)
            connection.sendall(b"\0\0\0\0")
            response = bytearray()
            while len(response) <= 1024:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                connection.settimeout(remaining)
                chunk = connection.recv(1024)
                if not chunk:
                    break
                response.extend(chunk)
                if b"\0" in chunk or b"\n" in chunk:
                    break
    except (OSError, TimeoutError) as error:
        raise ScannerScanError(content_submitted) from error

    message = bytes(response).decode("utf-8", "replace").strip("\0\r\n ")
    if message.endswith(" FOUND"):
        return ScannerScanResult("malicious", content_submitted)
    if message.endswith(" OK"):
        return ScannerScanResult("no_known_threat_detected", content_submitted)
    raise ScannerScanError(content_submitted)


def clamav_is_available(host: str, port: int, timeout: int) -> bool:
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(b"zPING\0")
            response = connection.recv(32)
    except (OSError, TimeoutError):
        return False
    return response.rstrip(b"\0\r\n ") == b"PONG"


def failed_upload_result(
    filename: str,
    size: int,
    declared_mime_type: str,
    explanation: str,
    status: Literal["unsupported", "not_scanned"] = "not_scanned",
) -> AttachmentScanResult:
    return AttachmentScanResult(
        filename=sanitize_filename(filename),
        size=max(0, size),
        declared_mime_type=declared_mime_type[:200],
        detected_file_type="Not inspected",
        scan_status=status,
        verdict="unknown",
        findings=[explanation],
        limitations=["No content scan was completed."],
    )


def analyze_attachment(
    filename: str,
    declared_mime_type: str,
    data: bytes,
    settings: Settings,
    external_provider_consent: bool = False,
    scanner: Callable[[bytes, str, int, int], str | ScannerScanResult] | None = None,
) -> AttachmentScanResult:
    safe_name = sanitize_filename(filename)
    declared_mime = (declared_mime_type or "")[:200]
    detected_type, allowed_extensions, allowed_mimes = _file_type(data, safe_name)
    digest = hashlib.sha256(data).hexdigest()
    findings = _static_findings(
        data,
        safe_name,
        detected_type,
        allowed_extensions,
        allowed_mimes,
        declared_mime,
        settings,
    )
    limitations = []
    if detected_type == "Unknown binary or data":
        limitations.append(
            "File signature was not recognized; the supplied extension and MIME type could not be confirmed."
        )

    if not data:
        return AttachmentScanResult(
            filename=safe_name,
            size=0,
            declared_mime_type=declared_mime,
            detected_file_type="Empty file",
            sha256=digest,
            scan_status="unsupported",
            verdict="unknown",
            findings=["Empty files are not supported for content analysis."],
            limitations=["No scanner processed the file contents."],
        )

    if not settings.attachment_scanner_host:
        return AttachmentScanResult(
            filename=safe_name,
            size=len(data),
            declared_mime_type=declared_mime,
            detected_file_type=detected_type,
            sha256=digest,
            scan_status="not_scanned",
            verdict="suspicious" if findings else "unknown",
            findings=findings + ["Scanner unavailable; no malware scan was performed."],
            limitations=limitations
            + ["File type and static checks do not replace antivirus scanning."],
        )

    if settings.attachment_scanner_is_external and not external_provider_consent:
        return AttachmentScanResult(
            filename=safe_name,
            size=len(data),
            declared_mime_type=declared_mime,
            detected_file_type=detected_type,
            sha256=digest,
            scan_status="not_scanned",
            verdict="suspicious" if findings else "unknown",
            findings=findings + ["External scanning was not authorized; the file was not forwarded."],
            limitations=limitations + ["The configured external provider did not receive the file."],
        )

    scan_function = scanner or scan_with_clamav
    started = time.monotonic()
    content_submitted = False
    try:
        scan_result = scan_function(
            data,
            settings.attachment_scanner_host,
            settings.attachment_scanner_port,
            settings.attachment_scanner_timeout_seconds,
        )
        if isinstance(scan_result, ScannerScanResult):
            scanner_result = scan_result.verdict
            content_submitted = scan_result.content_submitted
        else:
            scanner_result = scan_result
            content_submitted = True
    except ScannerScanError as error:
        elapsed = round((time.monotonic() - started) * 1000)
        return AttachmentScanResult(
            filename=safe_name,
            size=len(data),
            declared_mime_type=declared_mime,
            detected_file_type=detected_type,
            sha256=digest,
            scan_status="scan_failed",
            verdict="suspicious" if findings else "unknown",
            scanner="ClamAV",
            scan_time_ms=elapsed,
            findings=findings + ["The configured scanner could not complete this file scan."],
            limitations=limitations + ["No antivirus verdict is available for this file."],
            sent_to_external_provider=(
                settings.attachment_scanner_is_external and error.content_submitted
            ),
        )
    except (OSError, RuntimeError, TimeoutError):
        elapsed = round((time.monotonic() - started) * 1000)
        return AttachmentScanResult(
            filename=safe_name,
            size=len(data),
            declared_mime_type=declared_mime,
            detected_file_type=detected_type,
            sha256=digest,
            scan_status="scan_failed",
            verdict="suspicious" if findings else "unknown",
            scanner="ClamAV",
            scan_time_ms=elapsed,
            findings=findings + ["The configured scanner could not complete this file scan."],
            limitations=limitations + ["No antivirus verdict is available for this file."],
            sent_to_external_provider=False,
        )

    elapsed = round((time.monotonic() - started) * 1000)
    if scanner_result not in {
        "clean",
        "malicious",
        "no_known_threat_detected",
        "suspicious",
    }:
        return AttachmentScanResult(
            filename=safe_name,
            size=len(data),
            declared_mime_type=declared_mime,
            detected_file_type=detected_type,
            sha256=digest,
            scan_status="scan_failed",
            verdict="suspicious" if findings else "unknown",
            scanner="ClamAV",
            scan_time_ms=elapsed,
            findings=findings + ["The configured scanner returned an unusable verdict."],
            limitations=limitations + ["No antivirus verdict is available for this file."],
            sent_to_external_provider=(
                settings.attachment_scanner_is_external and content_submitted
            ),
        )
    if scanner_result == "malicious":
        findings.append("ClamAV detected a known threat.")
    elif scanner_result == "suspicious":
        findings.append("ClamAV flagged the file for review.")
    verdict = (
        "malicious"
        if scanner_result == "malicious"
        else "suspicious"
        if findings or scanner_result == "suspicious"
        else "no_known_threat_detected"
    )
    return AttachmentScanResult(
        filename=safe_name,
        size=len(data),
        declared_mime_type=declared_mime,
        detected_file_type=detected_type,
        sha256=digest,
        scan_status="scanned",
        verdict=verdict,
        scanner="ClamAV",
        scan_time_ms=elapsed,
        findings=findings,
        limitations=limitations + [
            "No known threat detected means only that the configured scanner found no threat."
        ],
        sent_to_external_provider=(
            settings.attachment_scanner_is_external and content_submitted
        ),
    )
