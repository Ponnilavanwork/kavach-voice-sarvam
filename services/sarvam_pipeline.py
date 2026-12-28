import base64
import io
import json
import os
import re
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv

load_dotenv()

LANGUAGE_MAP: Dict[str, str] = {
    "English": "en-IN",
    "Tamil": "ta-IN",
    "Hindi": "hi-IN",
    "Telugu": "te-IN",
    "Kannada": "kn-IN",
    "Malayalam": "ml-IN",
    "Marathi": "mr-IN",
    "Bengali": "bn-IN",
    "Gujarati": "gu-IN",
    "Punjabi": "pa-IN",
    "Odia": "od-IN",
}
CODE_TO_LANGUAGE: Dict[str, str] = {v: k for k, v in LANGUAGE_MAP.items()}

SCRIPT_RANGES: Dict[str, tuple] = {
    "Tamil": (0x0B80, 0x0BFF),
    "Hindi": (0x0900, 0x097F),
    "Marathi": (0x0900, 0x097F),
    "Telugu": (0x0C00, 0x0C7F),
    "Kannada": (0x0C80, 0x0CFF),
    "Malayalam": (0x0D00, 0x0D7F),
    "Bengali": (0x0980, 0x09FF),
    "Gujarati": (0x0A80, 0x0AFF),
    "Punjabi": (0x0A00, 0x0A7F),
    "Odia": (0x0B00, 0x0B7F),
}

_CLIENT = None


def _get_config(name: str, default: Optional[str] = None) -> Optional[str]:
    """Reads config from environment variables, falling back to Streamlit secrets."""
    value = os.getenv(name)
    if value:
        return value.strip()
    try:
        import streamlit as st

        secret_val = st.secrets.get(name)
        if secret_val:
            return str(secret_val).strip()
    except Exception:
        pass
    return default


def get_model_config() -> Dict[str, str]:
    """Returns active model identifiers for UI display and calls."""
    return {
        "stt": _get_config("SARVAM_STT_MODEL", "saaras:v4") or "saaras:v4",
        "prism": _get_config("SARVAM_PRISM_MODEL", "sarvam-prism") or "sarvam-prism",
        "llm": _get_config("SARVAM_LLM_MODEL", "sarvam-105b") or "sarvam-105b",
        "tf": _get_config("SARVAM_TF_MODEL", "glm5.3-flash") or "glm5.3-flash",
        "translate": _get_config("SARVAM_TRANSLATE_MODEL", "mayura:v1") or "mayura:v1",
        "tts": _get_config("SARVAM_TTS_MODEL", "bulbul:v4-pro") or "bulbul:v4-pro",
    }


def _get_client():
    """Lazily initializes the SarvamAI SDK client."""
    global _CLIENT
    if _CLIENT is not None:
        return _CLIENT

    api_key = _get_config("SARVAM_API_KEY")
    if not api_key:
        raise ValueError(
            "Missing SARVAM_API_KEY. Set it in your local .env or Streamlit Cloud Secrets."
        )

    from sarvamai import SarvamAI

    _CLIENT = SarvamAI(api_subscription_key=api_key)
    return _CLIENT


def has_api_key() -> bool:
    """Checks whether SARVAM_API_KEY is configured without raising."""
    return bool(_get_config("SARVAM_API_KEY"))


def _strip_tags(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text or "").strip()


def is_in_target_script(text: str, language_name: str) -> bool:
    """Checks if text is predominantly written in the selected language's native script."""
    cleaned = _strip_tags(text)
    if not cleaned:
        return False
    if language_name == "English":
        return not any(
            lo <= ord(ch) <= hi for ch in cleaned for lo, hi in SCRIPT_RANGES.values()
        )
    bounds = SCRIPT_RANGES.get(language_name)
    if not bounds:
        return True
    lo, hi = bounds
    target_chars = sum(1 for ch in cleaned if lo <= ord(ch) <= hi)
    latin_chars = sum(1 for ch in cleaned if "a" <= ch.lower() <= "z")
    total = target_chars + latin_chars
    return total > 0 and (target_chars / total) >= 0.5


def ensure_language(
    text: str,
    target_language_name: str,
    source_language_name: str = "auto",
    force: bool = False,
) -> str:
    """Translates text via Mayura if it isn't already in target_language_name's script."""
    plain = _strip_tags(text)
    if not plain or (not force and is_in_target_script(plain, target_language_name)):
        return plain
    try:
        tr = translate_text(
            plain,
            target_language_name=target_language_name,
            source_language_name=source_language_name,
        )
        translated = (tr.get("translated_text") or "").strip()
        return translated or plain
    except Exception:
        return plain


def extract_json_object(raw_content: str) -> Optional[Dict[str, Any]]:
    """Safely extracts the first JSON object from model output."""
    if not raw_content:
        return None

    cleaned = raw_content.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)

    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if match:
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def transcribe_audio(audio_bytes: bytes, language_name: str = "English") -> str:
    """Transcribes user audio using Sarvam Saaras STT."""
    client = _get_client()
    models = get_model_config()
    lang_code = LANGUAGE_MAP.get(language_name, "en-IN")

    audio_file = io.BytesIO(audio_bytes)
    audio_file.name = "query.wav"

    response = client.speech_to_text.transcribe(
        file=audio_file,
        model=models["stt"],
        language_code=lang_code,
    )
    return response.transcript if hasattr(response, "transcript") else str(response)


def translate_text(
    text: str,
    target_language_name: str = "English",
    source_language_name: str = "auto",
) -> Dict[str, str]:
    """Translates text across Indian languages using Sarvam Mayura (max 1,000 chars)."""
    cleaned = (text or "").strip()
    if not cleaned:
        return {"translated_text": "", "source_language_code": "auto"}

    tgt_code = LANGUAGE_MAP.get(target_language_name, "en-IN")
    src_code = (
        "auto"
        if source_language_name == "auto"
        else LANGUAGE_MAP.get(source_language_name, "auto")
    )

    if src_code == tgt_code:
        return {"translated_text": cleaned, "source_language_code": src_code}

    client = _get_client()
    models = get_model_config()

    response = client.text.translate(
        input=cleaned[:950],
        source_language_code=src_code,
        target_language_code=tgt_code,
        model=models["translate"],
        mode="modern-colloquial",
    )

    translated = getattr(response, "translated_text", str(response))
    detected_code = getattr(response, "source_language_code", src_code) or src_code
    return {
        "translated_text": translated,
        "source_language_code": detected_code,
    }


def classify_with_prism(
    text: str, forensic_context: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Runs fast calibrated scam triage using Sarvam Prism (Decisions API)."""
    client = _get_client()
    models = get_model_config()

    if not hasattr(client, "decisions"):
        raise RuntimeError(
            "Installed sarvamai SDK does not expose client.decisions yet."
        )

    hints = ""
    if forensic_context and forensic_context.get("signals"):
        hints = "\nPre-scan signals: " + "; ".join(forensic_context["signals"][:4])

    state = (
        "Classify this message or call transcript received by a user in India for scam risk.\n"
        f"Message:\n{text[:1500]}{hints}"
    )

    questions = {
        "is_scam": {
            "type": "noul",
            "instructions": (
                "Is this message likely a phishing attempt, payment fraud, "
                "or social-engineering scam?"
            ),
            "criteria": {
                "true": (
                    "Contains phishing links, APK lures, fake urgency, requests for "
                    "OTP/UPI PIN/QR scan to receive money, or police/utility threats."
                ),
                "false": (
                    "Legitimate routine bank debit/credit alert or benign message with "
                    "no suspicious links, credential requests, or coercive threats."
                ),
            },
        },
        "scam_category": {
            "type": "choice",
            "instructions": "Which category best fits this message?",
            "criteria": {
                "KYC Phishing": (
                    "Bank KYC expiry, account block threat, or suspicious link/APK"
                ),
                "UPI / QR Refund Scam": (
                    "Fake cashback, refund, or request to scan QR / enter UPI PIN"
                ),
                "Digital Arrest / Impersonation": (
                    "Caller claiming to be police, CBI, customs, or court threatening arrest"
                ),
                "Utility / Account Block Threat": (
                    "Electricity, gas, SIM, or parcel disconnection threat demanding urgent call"
                ),
                "Legitimate Notification": (
                    "Genuine bank debit/credit alert with no suspicious links, PIN requests, or threats"
                ),
            },
        },
        "severity": {
            "type": "score",
            "instructions": "Rate the immediate financial or identity-theft risk.",
            "criteria": ["safe", "low", "moderate", "high", "critical"],
        },
    }

    response = client.decisions.create(
        model=models["prism"],
        state=state,
        questions=questions,
    )

    raw = (
        response.model_dump()
        if hasattr(response, "model_dump")
        else (response if isinstance(response, dict) else {"raw": str(response)})
    )
    answers = (
        raw.get("answers")
        or raw.get("decisions")
        or raw.get("results")
        or raw.get("responses")
        or raw
    )
    return {
        "model": models["prism"],
        "answers": answers,
        "raw": raw,
    }


def _normalize_llm_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizes keys and types returned by Sarvam 105B."""
    risk = str(payload.get("risk_level", "MEDIUM")).upper().strip()
    if risk not in {"HIGH", "MEDIUM", "SAFE"}:
        risk = "MEDIUM"

    action_steps = payload.get("action_steps")
    if not isinstance(action_steps, list):
        action_steps = [
            "Do not click any links, scan QR codes, or share OTPs/UPI PINs.",
            "Verify directly through the official app, branch, or helpline 1930.",
        ]
    action_steps = [str(s).strip() for s in action_steps if str(s).strip()][:5]

    red_flags = payload.get("red_flags")
    if not isinstance(red_flags, list):
        red_flags = []
    red_flags = [str(r).strip() for r in red_flags if str(r).strip()][:5]

    summary = str(payload.get("summary", "")).strip()
    scam_type = (
        str(payload.get("scam_type", "Suspicious Activity")).strip()
        or "Suspicious Activity"
    )

    voice_script = _strip_tags(str(payload.get("voice_script", summary)))
    if not voice_script:
        voice_script = "Please stay calm and verify this message before taking any action."

    return {
        "risk_level": risk,
        "scam_type": scam_type,
        "summary": summary,
        "red_flags": red_flags,
        "action_steps": action_steps,
        "voice_script": voice_script[:490],
    }


def analyze_scam(
    text: str,
    language_name: str = "English",
    forensic_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Analyzes a message/call using Sarvam 105B with 1 retry and explicit source logging."""
    client = _get_client()
    models = get_model_config()

    context_lines: List[str] = []
    if forensic_context:
        context_lines.append(
            f"Deterministic Pre-Scan Score: {forensic_context.get('forensic_score', 0)}/100 "
            f"({forensic_context.get('heuristic_level', 'SAFE')})"
        )
        signals = forensic_context.get("signals") or []
        if signals:
            context_lines.append("Matched Indicators: " + "; ".join(signals[:5]))
    forensic_block = "\n".join(context_lines) if context_lines else "No pre-scan alerts."

    script_rule = (
        f"Write ALL values for scam_type, summary, red_flags, action_steps, and voice_script "
        f"in NATIVE {language_name} script ONLY (no English sentences and no Romanized "
        f"transliteration such as Tanglish or Hinglish)."
        if language_name != "English"
        else "Write all values in clear, simple English."
    )

    system_prompt = (
        "You are KavachVoice, a calm, empathetic cyber-safety specialist protecting everyday "
        f"users and elders from digital scams in India. {script_rule} "
        "Respond using ONE valid JSON object ONLY (no markdown fences, no commentary) with keys:\n"
        '- "risk_level": "HIGH", "MEDIUM", or "SAFE"\n'
        '- "scam_type": Short label (e.g., KYC phishing, UPI QR scam, Digital Arrest, Legitimate alert)\n'
        '- "summary": 1-2 clear sentences explaining why it is or is not a scam.\n'
        '- "red_flags": List of 1-4 concise warning signs (empty list [] if SAFE).\n'
        '- "action_steps": List of 2-3 immediate, practical steps the user should take.\n'
        '- "voice_script": Comforting spoken advice (MAX 380 characters) as plain '
        "natural speech with NO XML/HTML tags or brackets."
    )

    user_prompt = (
        f"Message / extracted document / transcript:\n{text[:2500]}\n\n"
        f"Technical Pre-Scan Context (avoid false alarms on legitimate debit alerts):\n"
        f"{forensic_block}"
    )

    raw_content = ""
    parsed = None
    for attempt in range(2):
        retry_hint = (
            ""
            if attempt == 0
            else "\nIMPORTANT: Output ONLY raw JSON starting with '{' and ending with '}'."
        )
        response = client.chat.completions(
            model=models["llm"],
            messages=[
                {"role": "system", "content": system_prompt + retry_hint},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1 if attempt else 0.2,
            max_tokens=4096,
            reasoning_effort="low",
        )
        message = response.choices[0].message
        raw_content = message.content if message and message.content else ""
        parsed = extract_json_object(raw_content)
        if parsed:
            break

    if parsed:
        normalized = _normalize_llm_payload(parsed)
        if language_name != "English":
            normalized["scam_type"] = ensure_language(normalized["scam_type"], language_name)
            normalized["summary"] = ensure_language(normalized["summary"], language_name)
            normalized["red_flags"] = [
                ensure_language(f, language_name) for f in normalized["red_flags"]
            ]
            normalized["action_steps"] = [
                ensure_language(s, language_name) for s in normalized["action_steps"]
            ]
            normalized["voice_script"] = ensure_language(
                normalized["voice_script"], language_name
            )[:480]
        normalized["analysis_source"] = "llm"
        normalized["fallback_reason"] = ""
        return normalized

    fallback_level = (
        forensic_context.get("heuristic_level", "MEDIUM") if forensic_context else "MEDIUM"
    )
    reason = "empty_response" if not raw_content.strip() else "invalid_json_output"
    if raw_content.strip():
        fallback_summary = raw_content.strip()[:300]
    elif fallback_level == "SAFE":
        fallback_summary = (
            "No suspicious links, urgency tactics, or payment traps were detected. "
            "Still verify unexpected transactions via your official bank app."
        )
    else:
        fallback_summary = (
            "Suspicious patterns were detected locally. Please review the forensic "
            "indicators below and verify directly."
        )

    scam_type = (
        "Routine / Low-Risk Message"
        if fallback_level == "SAFE"
        else "Suspicious Pattern Detected"
    )
    red_flags = (forensic_context or {}).get("signals", [])[:3]
    action_steps = (
        [
            "Never share OTPs or UPI PINs with callers.",
            "Check transaction status inside your official bank app.",
        ]
        if fallback_level == "SAFE"
        else [
            "Do not click any links or share OTPs/UPI PINs.",
            "Verify directly with your bank or call 1930.",
        ]
    )

    if language_name != "English":
        scam_type = ensure_language(scam_type, language_name)
        fallback_summary = ensure_language(fallback_summary, language_name)
        red_flags = [ensure_language(f, language_name) for f in red_flags]
        action_steps = [ensure_language(s, language_name) for s in action_steps]

    normalized = _normalize_llm_payload(
        {
            "risk_level": fallback_level,
            "scam_type": scam_type,
            "summary": fallback_summary,
            "red_flags": red_flags,
            "action_steps": action_steps,
            "voice_script": _strip_tags(fallback_summary)[:360],
        }
    )
    normalized["analysis_source"] = "fallback"
    normalized["fallback_reason"] = reason
    return normalized


def synthesize_speech(script: str, language_name: str = "English") -> bytes:
    """Converts the safety warning to WAV audio using Sarvam Bulbul TTS."""
    client = _get_client()
    models = get_model_config()
    lang_code = LANGUAGE_MAP.get(language_name, "en-IN")

    spoken_body = _strip_tags(script)
    if spoken_body and not is_in_target_script(spoken_body, language_name):
        spoken_body = ensure_language(spoken_body, language_name)

    safe_text = spoken_body[:495]
    if not safe_text:
        raise ValueError("No spoken text available for TTS.")

    response = client.text_to_speech.convert(
        text=safe_text,
        language_code=lang_code,
        model=models["tts"],
    )

    if hasattr(response, "audios") and response.audios:
        return base64.b64decode(response.audios[0])
    raise RuntimeError("No audio returned from Sarvam TTS API.")