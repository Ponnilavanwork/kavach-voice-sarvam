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
        "llm": _get_config("SARVAM_LLM_MODEL", "sarvam-105b") or "sarvam-105b",
        "translate": _get_config("SARVAM_TRANSLATE_MODEL", "mayura:v1") or "mayura:v1",
        "tts": _get_config("SARVAM_TTS_MODEL", "bulbul:v4-flash") or "bulbul:v4-flash",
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


def extract_json_object(raw_content: str) -> Optional[Dict[str, Any]]:
    """Safely extracts the first JSON object from model output."""
    if not raw_content:
        return None

    cleaned = raw_content.strip()
    # Strip markdown code fences if present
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
    scam_type = str(payload.get("scam_type", "Suspicious Activity")).strip() or "Suspicious Activity"

    voice_script = str(payload.get("voice_script", summary)).strip()
    if not voice_script:
        voice_script = "Please stay calm and verify this message before taking any action."
    if not voice_script.startswith("<"):
        voice_script = f"<calm>{voice_script}"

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
    """Analyzes a suspicious message/call using Sarvam 105B with forensic context."""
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

    system_prompt = (
        "You are KavachVoice, a calm, empathetic cyber-safety specialist protecting everyday "
        f"users and elders from digital scams in India. Respond strictly in {language_name} "
        "using valid JSON ONLY (no markdown, no commentary) with these exact keys:\n"
        '- "risk_level": "HIGH", "MEDIUM", or "SAFE"\n'
        '- "scam_type": Short label (e.g., "KYC Phishing", "UPI QR Scam", "Digital Arrest", "Legitimate Bank Alert")\n'
        '- "summary": 1-2 clear sentences explaining why it is or is not a scam.\n'
        '- "red_flags": List of 1-4 concise warning signs (empty list [] if SAFE).\n'
        '- "action_steps": List of 2-3 immediate, practical steps the user should take.\n'
        '- "voice_script": Comforting spoken advice (MAX 380 characters) starting with <calm> '
        "so it can be read aloud directly. Never tell users to enter a UPI PIN to receive money."
    )

    user_prompt = (
        f"Suspicious message/call transcript:\n{text}\n\n"
        f"Technical Pre-Scan Context (verify critically, avoid false alarms on legitimate debit alerts):\n"
        f"{forensic_block}"
    )

    response = client.chat.completions(
        model=models["llm"],
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        temperature=0.2,
        max_tokens=2048,
        reasoning_effort="none",
    )

    message = response.choices[0].message
    raw_content = message.content if message and message.content else ""

    parsed = extract_json_object(raw_content)
    if parsed:
        return _normalize_llm_payload(parsed)

    # Graceful fallback if reasoning exhausted tokens or returned non-JSON
    fallback_summary = (
        raw_content.strip()[:300]
        if raw_content.strip()
        else "Automated AI response was incomplete; rely on the forensic indicators below and verify directly."
    )
    fallback_level = (
        forensic_context.get("heuristic_level", "MEDIUM") if forensic_context else "MEDIUM"
    )
    if raw_content.strip():
        fallback_summary = raw_content.strip()[:300]
    elif fallback_level == "SAFE":
        fallback_summary = "No suspicious links, urgency tactics, or payment traps were detected. Still verify unexpected transactions via your official bank app."
    else:
        fallback_summary = "Suspicious patterns were detected locally. Please review the forensic indicators below and verify directly."

    return _normalize_llm_payload(
        {
            "risk_level": fallback_level,
            "scam_type": "Routine / Low-Risk Message" if fallback_level == "SAFE" else "Suspicious Pattern Detected",
            "summary": fallback_summary,
            "red_flags": (forensic_context or {}).get("signals", [])[:3],
            "action_steps": (
                ["Never share OTPs or UPI PINs with callers.", "Check transaction status inside your official bank app."]
                if fallback_level == "SAFE"
                else ["Do not click any links or share OTPs/UPI PINs.", "Verify directly with your bank or call 1930."]
            ),
            "voice_script": f"<calm>{fallback_summary[:360]}",
        }
    )


def synthesize_speech(script: str, language_name: str = "English") -> bytes:
    """Converts the safety warning to WAV audio using Sarvam Bulbul TTS."""
    client = _get_client()
    models = get_model_config()
    lang_code = LANGUAGE_MAP.get(language_name, "en-IN")
    safe_text = (script or "").strip()[:495]

    response = client.text_to_speech.convert(
        text=safe_text,
        language_code=lang_code,
        model=models["tts"],
    )

    if hasattr(response, "audios") and response.audios:
        return base64.b64decode(response.audios[0])
    raise RuntimeError("No audio returned from Sarvam TTS API.")