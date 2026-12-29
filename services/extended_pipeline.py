import io
import re
import time
import urllib.request
import zipfile
from typing import Any, Dict, Optional

from services.sarvam_pipeline import (
    LANGUAGE_MAP,
    _get_client,
    _get_config,
    extract_json_object,
)

TERMINAL_DOC_STATUSES = {"completed", "partially_completed", "failed", "rejected"}

# Dictate uses ISO code "or-IN" for Odia rather than "od-IN".
DICTATE_LANG_OVERRIDES = {"Odia": "or-IN"}

COMPLAINT_OUTPUT_RULES = (
    "You are extracting structured cybercrime complaint fields from a spoken Indian scam report. "
    "Return valid JSON ONLY (no markdown, no explanation) with these exact flat keys:\n"
    '- "incident_type": choose the closest match from '
    '["KYC phishing", "UPI fraud", "Digital Arrest", "Electricity bill scam", "OTP scam", "Job scam", "other"]. '
    "Only use \"other\" if none apply.\n"
    '- "amount_lost_inr": digits only string (e.g. "4500"), converting spoken words to numerals. Use null only if no loss occurred.\n'
    '- "incident_datetime": exact date and time mentioned (e.g. "28 Dec 2026, 9:00 PM") or null.\n'
    '- "suspect_contact": phone number (preserve ALL 10 digits with no missing trailing digits), '
    "UPI ID, or suspicious URL mentioned (normalize spoken 'dot' to '.'). Use null if none mentioned.\n"
    '- "complaint_summary": clear 2-3 sentence formal English summary suitable for India\'s '
    "1930 helpline and cybercrime.gov.in portal.\n"
    '- "recommended_actions": short string listing immediate next steps (e.g., call 1930, freeze UPI/bank card, preserve screenshots).\n'
    "Write every JSON value in English. Do not omit any key."
)


def _backfill_complaint_fields(
    structured: Optional[Dict[str, Any]], cleaned_text: str
) -> Dict[str, Any]:
    """Deterministically fills missing/weak Dictate JSON fields from the cleaned transcript."""
    result: Dict[str, Any] = dict(structured) if isinstance(structured, dict) else {}
    text = (cleaned_text or "").strip()
    lower = text.lower()

    # 1. incident_type backfill if missing or generic "other"
    current_type = str(result.get("incident_type") or "").strip().lower()
    if not current_type or current_type == "other":
        if "digital arrest" in lower or "police" in lower or "cbi" in lower:
            result["incident_type"] = "Digital Arrest"
        elif "electricity" in lower or "power cut" in lower or "power will be" in lower:
            result["incident_type"] = "Electricity bill scam"
        elif "kyc" in lower:
            result["incident_type"] = "KYC phishing"
        elif "upi" in lower or "refund" in lower:
            result["incident_type"] = "UPI fraud"
        elif "otp" in lower:
            result["incident_type"] = "OTP scam"
        elif not result.get("incident_type"):
            result["incident_type"] = "other"

    # 2. amount_lost_inr backfill (e.g., "Rs. 4,500", "₹4500", "4500 rupees")
    if not result.get("amount_lost_inr"):
        amt_match = re.search(
            r"(?:rs\.?|inr|₹)\s*([\d,]+(?:\.\d{1,2})?)|([\d,]+(?:\.\d{1,2})?)\s*(?:rupees|rs\b|inr\b)",
            text,
            re.IGNORECASE,
        )
        if amt_match:
            raw_amt = (amt_match.group(1) or amt_match.group(2) or "").replace(",", "")
            if raw_amt:
                result["amount_lost_inr"] = raw_amt

    # 3. suspect_contact backfill (10-digit Indian phone, UPI ID, or URL)
    if not result.get("suspect_contact"):
        contacts = []
        # Normalize spaced/hyphenated digits for 10-digit phone detection
        compact_phones = re.findall(r"(?<!\d)(?:\+?91[\s-]?)?([6-9](?:[\s-]?\d){9})(?!\d)", text)
        for p in compact_phones:
            digits = re.sub(r"\D", "", p)
            if len(digits) == 10 and digits not in contacts:
                contacts.append(digits)

        upi_ids = re.findall(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b", text)
        for u in upi_ids:
            if u not in contacts:
                contacts.append(u)

        urls = re.findall(
            r"\b(?:https?://)?(?:bit\.ly|tinyurl\.com|t\.co|[a-zA-Z0-9-]+\.(?:com|in|org|net|xyz|top|ly))(?:/[^\s,)]*)?",
            text,
            re.IGNORECASE,
        )
        for url in urls:
            if "cybercrime.gov.in" not in url.lower() and url not in contacts:
                contacts.append(url)

        if contacts:
            result["suspect_contact"] = ", ".join(contacts[:3])

    # 4. Ensure summary & recommended actions exist
    if not result.get("complaint_summary") and text:
        result["complaint_summary"] = text
    if not result.get("recommended_actions"):
        result["recommended_actions"] = (
            "Call 1930 immediately, report on cybercrime.gov.in, ask your bank to freeze "
            "the affected UPI/account, and preserve SMS, call logs, and transaction receipts."
        )

    return result


def run_token_factory_consensus(
    text: str,
    primary_risk: str,
    forensic_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Token Factory (#6): calls an open-weight model (default: glm5.3-flash) via
    client.chat.completions_v2 for an independent second opinion on scam risk.
    """
    client = _get_client()
    if not hasattr(client.chat, "completions_v2"):
        raise RuntimeError(
            "Installed sarvamai SDK does not expose client.chat.completions_v2."
        )

    model = _get_config("SARVAM_TF_MODEL", "glm5.3-flash") or "glm5.3-flash"

    hints = ""
    if forensic_context and forensic_context.get("signals"):
        hints = "\nLocal IoC hints: " + "; ".join(forensic_context["signals"][:4])

    prompt = (
        "You are an independent cybersecurity verifier reviewing a suspicious Indian SMS, "
        "document text, or call transcript. Avoid false alarms on legitimate bank debit alerts.\n"
        f"Message:\n{text[:1500]}{hints}\n\n"
        'Respond with valid JSON ONLY: {"risk_level": "HIGH"|"MEDIUM"|"SAFE", '
        '"reason": "one crisp sentence"}'
    )

    response = client.chat.completions_v2(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.1,
        max_tokens=500,
    )
    choices = getattr(response, "choices", None) or []
    raw = (
        (choices[0].message.content or "").strip()
        if choices and getattr(choices[0], "message", None)
        else ""
    )
    parsed = extract_json_object(raw)
    parsed_level = (
        str(parsed.get("risk_level", "")).upper().strip() if parsed else ""
    )
    parse_ok = parsed_level in {"HIGH", "MEDIUM", "SAFE"}
    second_level = parsed_level if parse_ok else "MEDIUM"
    reason = (
        str(parsed.get("reason", "")).strip()
        if parsed and str(parsed.get("reason", "")).strip()
        else (raw[:220] or "Model did not return structured JSON.")
    )

    return {
        "model": model,
        "risk_level": second_level,
        "agrees_with_primary": (
            parse_ok and second_level == str(primary_risk).upper().strip()
        ),
        "parse_ok": parse_ok,
        "reason": reason,
        "raw": raw,
    }


def parse_document_with_doc_ai(
    file_bytes: bytes,
    filename: str,
    mime_type: str = "application/pdf",
    language_name: str = "English",
    timeout_sec: int = 90,
) -> Dict[str, Any]:
    """
    Document AI (#7): parses PDFs, scans, or screenshots (up to 10 pages) into
    Markdown using Sarvam Vision. Uses get_download_url() for Parse job output.
    """
    client = _get_client()
    lang_code = LANGUAGE_MAP.get(language_name, "en-IN")
    safe_name = (filename or "document.pdf").strip() or "document.pdf"

    job = client.doc_ai.parse(
        file=[(safe_name, io.BytesIO(file_bytes), mime_type)],
        language=lang_code,
        output_format="md",
        auto_orient=True,
    )
    job_id = getattr(job, "job_id", None) or getattr(job, "id", None)
    if not job_id:
        raise RuntimeError(f"Document AI did not return a job ID: {job}")

    deadline = time.monotonic() + timeout_sec
    status = "submitted"
    while time.monotonic() < deadline:
        st = client.doc_ai.get_status(job_id=job_id)
        status = str(getattr(st, "status", st)).strip().lower()
        if status in TERMINAL_DOC_STATUSES:
            break
        time.sleep(3)

    if status not in ("completed", "partially_completed"):
        raise RuntimeError(f"Document AI job {job_id} ended with status: {status}")

    dl = client.doc_ai.get_download_url(job_id=job_id)
    dl_url = str(
        getattr(dl, "url", None) or getattr(dl, "download_url", None) or ""
    ).strip()
    if not dl_url.startswith(("https://", "http://")):
        raise RuntimeError(
            f"Invalid download URL returned for Document AI job {job_id}."
        )

    with urllib.request.urlopen(dl_url, timeout=30) as resp:
        payload_bytes = resp.read()

    if zipfile.is_zipfile(io.BytesIO(payload_bytes)):
        with zipfile.ZipFile(io.BytesIO(payload_bytes)) as zf:
            names = sorted(zf.namelist())
            target_files = [n for n in names if n.lower().endswith(".md")]
            if not target_files:
                target_files = [
                    n for n in names if n.lower().endswith((".txt", ".html"))
                ]
            markdown = "\n\n".join(
                zf.read(n).decode("utf-8", errors="replace") for n in target_files
            )
    else:
        markdown = payload_bytes.decode("utf-8", errors="replace")

    return {
        "job_id": job_id,
        "status": status,
        "language": lang_code,
        "markdown": markdown.strip(),
    }


def format_complaint_text(
    structured: Optional[Dict[str, Any]], cleaned_text: str
) -> str:
    """Formats a structured Dictate output into a ready-to-paste 1930 complaint draft."""
    lines = [
        "Cybercrime Incident Complaint Draft (1930 / cybercrime.gov.in)",
        "=" * 62,
    ]
    if structured:
        lines.extend(
            [
                f"Incident Type      : {structured.get('incident_type') or 'Unspecified'}",
                f"Amount Lost (INR)  : {structured.get('amount_lost_inr') or 'None / Not stated'}",
                f"Date / Time        : {structured.get('incident_datetime') or 'Not stated'}",
                f"Suspect Contact/ID : {structured.get('suspect_contact') or 'Not stated'}",
                "",
                "Formal Summary:",
                str(structured.get("complaint_summary") or cleaned_text).strip(),
                "",
                "Recommended Actions:",
                str(
                    structured.get("recommended_actions")
                    or "Call 1930 immediately and preserve call logs, SMS, and payment receipts."
                ).strip(),
            ]
        )
    else:
        lines.extend(["", "Spoken Report (Cleaned):", cleaned_text.strip()])

    lines.extend(
        [
            "",
            "Original Cleaned Statement:",
            cleaned_text.strip() or "(empty)",
            "",
            "Emergency Helpline: 1930 | Official Portal: https://cybercrime.gov.in",
        ]
    )
    return "\n".join(lines)


def dictate_incident_report(
    audio_bytes: bytes,
    language_name: str = "English",
    filename: str = "incident.wav",
) -> Dict[str, Any]:
    """
    Dictate (#8): converts a <=30s spoken scam report into clean finished text
    plus structured JSON complaint fields via output_rules, with deterministic
    regex backfill for critical fields.
    """
    client = _get_client()
    lang_code = DICTATE_LANG_OVERRIDES.get(
        language_name, LANGUAGE_MAP.get(language_name, "en-IN")
    )

    audio_file = io.BytesIO(audio_bytes)
    audio_file.name = filename

    response = client.dictate.transcribe(
        file=audio_file,
        language_code=lang_code,
        mode="transcribe",
        output_rules=COMPLAINT_OUTPUT_RULES,
    )

    data = (
        response.model_dump()
        if hasattr(response, "model_dump")
        else {"raw": str(response)}
    )
    cleaned_text = str(data.get("text") or data.get("transcript") or "").strip()
    raw_transcript = str(data.get("transcript") or "").strip()

    output_block = data.get("output") or {}
    output_text = (
        output_block.get("text", "")
        if isinstance(output_block, dict)
        else getattr(output_block, "text", "")
    )
    parsed = extract_json_object(str(output_text or ""))
    structured = _backfill_complaint_fields(parsed, cleaned_text or raw_transcript)

    return {
        "language": lang_code,
        "model": data.get("model", "dictate-v1"),
        "transcript": raw_transcript,
        "cleaned_text": cleaned_text,
        "degraded": data.get("degraded"),
        "structured": structured,
        "draft_text": format_complaint_text(structured, cleaned_text),
        "raw": data,
    }