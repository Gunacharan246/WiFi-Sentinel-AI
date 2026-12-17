"""Downloadable PDF security report generator (strictly zero credentials)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Sequence

from app.schemas.analysis import NetworkAnalysisInput
from app.services.security_analyzer import analyze_network_configuration

FORBIDDEN_REPORT_KEYS = ("password", "passphrase", "psk", "secret", "key_material", "ciphertext")


@dataclass(frozen=True)
class SecurityReportPayload:
    title: str
    scan_date: str
    network_details: list[dict[str, str | int]]
    overall_score: int
    risk_classification: str
    identified_concerns: list[str]
    ai_recommendations: list[str]
    final_summary: str


def build_report_payload(
    networks: Sequence[NetworkAnalysisInput],
    scan_date: str | None = None,
    extra_recommendations: Sequence[str] = (),
) -> SecurityReportPayload:
    """Assemble sanitized security report metadata (never accepts or outputs credentials)."""
    ts = scan_date or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    analyses = [analyze_network_configuration(n) for n in networks]

    details: list[dict[str, str | int]] = []
    concerns: list[str] = []
    recs: list[str] = []

    for net, res in zip(networks, analyses):
        details.append(
            {
                "ssid": net.ssid,
                "bssid": net.bssid,
                "protocol": res.security_protocol,
                "cipher": net.cipher,
                "signal_dbm": net.signal_dbm,
                "frequency_mhz": net.frequency_mhz or 0,
                "channel": net.channel or 0,
                "score": res.security_score,
                "risk_level": res.risk_level,
                "assessment": res.encryption_explanation,
            }
        )
        for w in res.configuration_weaknesses:
            entry = f"{net.ssid}: {w}"
            if entry not in concerns:
                concerns.append(entry)
        for r in res.recommendations:
            if r not in recs:
                recs.append(r)

    for r in extra_recommendations:
        if r not in recs:
            recs.append(r)

    if analyses:
        avg_score = int(round(sum(a.security_score for a in analyses) / len(analyses)))
    else:
        avg_score = 0

    if avg_score >= 80:
        overall_risk = "Low"
    elif avg_score >= 55:
        overall_risk = "Medium"
    elif avg_score >= 30:
        overall_risk = "High"
    else:
        overall_risk = "Critical"

    if not concerns:
        concerns.append("No legacy-protocol weaknesses observed in scanned beacon metadata.")
    if not recs:
        recs.append("Maintain WPA3/WPA2-AES with strong 14+ character passphrases and updated router firmware.")

    summary = (
        f"Assessed {len(details)} network(s) on {ts}. Overall posture score: {avg_score}/100 ({overall_risk} risk). "
        "Assessment reflects observable configuration telemetry only; no credentials or passphrases are stored or included."
    )

    return SecurityReportPayload(
        title="WiFi Sentinel AI — Security Assessment Report",
        scan_date=ts,
        network_details=details,
        overall_score=avg_score,
        risk_classification=overall_risk,
        identified_concerns=concerns,
        ai_recommendations=recs,
        final_summary=summary,
    )


def render_report_text(payload: SecurityReportPayload) -> str:
    """Render clean plain-text preview of the security report."""
    lines = [
        payload.title,
        "=" * len(payload.title),
        f"Scan Date: {payload.scan_date}",
        f"Overall Security Score: {payload.overall_score}/100",
        f"Risk Classification: {payload.risk_classification}",
        "",
        "Network Details & Security Assessment:",
    ]
    if not payload.network_details:
        lines.append("  - No networks included in scan.")
    for item in payload.network_details:
        lines.append(
            f"  - {item['ssid']} (BSSID: {item['bssid']}) | Protocol: {item['protocol']} ({item['cipher']}) | "
            f"Signal: {item['signal_dbm']} dBm | Score: {item['score']}/100 ({item['risk_level']})"
        )
        lines.append(f"    Assessment: {item['assessment']}")

    lines += ["", "Identified Concerns:"] + [f"  * {c}" for c in payload.identified_concerns]
    lines += ["", "AI Recommendations:"] + [f"  + {r}" for r in payload.ai_recommendations]
    lines += ["", "Final Summary:", f"  {payload.final_summary}"]
    return "\n".join(lines)


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_report_pdf_bytes(payload: SecurityReportPayload) -> bytes:
    """Generate a valid single/multi-line PDF 1.4 document with zero external dependencies."""
    text_lines = render_report_text(payload).splitlines()
    # Wrap long lines cleanly at 92 chars
    wrapped: list[str] = []
    for line in text_lines:
        if len(line) <= 92:
            wrapped.append(line)
        else:
            words = line.split(" ")
            buf = ""
            for word in words:
                if len(buf) + len(word) + 1 <= 92:
                    buf = f"{buf} {word}".strip()
                else:
                    if buf:
                        wrapped.append(buf)
                    buf = word
            if buf:
                wrapped.append(buf)

    pages_lines = [wrapped[i : i + 48] for i in range(0, max(1, len(wrapped)), 48)]
    objects: list[bytes] = []

    # 1: Catalog, 2: Pages, 3: Font
    page_obj_ids: list[int] = []
    next_id = 4
    content_entries: list[tuple[int, int, bytes]] = []
    for page in pages_lines:
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_obj_ids.append(page_id)

        stream_cmds = ["BT", "/F1 10 Tf", "48 752 Td", "14 TL"]
        for idx, line in enumerate(page):
            escaped = _pdf_escape(line.encode("latin-1", errors="replace").decode("latin-1"))
            if idx == 0:
                stream_cmds.append(f"({escaped}) Tj")
            else:
                stream_cmds.append(f"T* ({escaped}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")
        content_entries.append((page_id, content_id, stream_bytes))

    kids_ref = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids_ref}] /Count {len(page_obj_ids)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")

    for page_id, content_id, stream_bytes in content_entries:
        objects.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )
        objects.append(
            f"{content_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)
