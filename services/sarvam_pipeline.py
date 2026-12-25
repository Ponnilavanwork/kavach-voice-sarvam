import base64
import io
import json
import os
from dotenv import load_dotenv
from sarvamai import SarvamAI

load_dotenv()

API_KEY = os.getenv("SARVAM_API_KEY")
TTS_MODEL = os.getenv("SARVAM_TTS_MODEL")

if not API_KEY:
    raise ValueError("Missing SARVAM_API_KEY in environment variables.")

client = SarvamAI(api_subscription_key=API_KEY)

LANGUAGE_MAP = {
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


def transcribe_audio(audio_bytes: bytes, language_name: str = "English") -> str:
    """Transcribes user audio using Sarvam Saaras STT."""
    lang_code = LANGUAGE_MAP.get(language_name, "en-IN")
    audio_file = io.BytesIO(audio_bytes)
    audio_file.name = "query.wav"

    response = client.speech_to_text.transcribe(
        file=audio_file,
        model="saaras:v2.5",
        language_code=lang_code,
    )
    return response.transcript if hasattr(response, "transcript") else str(response)


def analyze_scam(text: str, language_name: str = "English") -> dict:
    """Analyzes a suspicious message/call using Sarvam 105B."""
    system_prompt = (
        f"You are KavachVoice, a calm, empathetic cyber-safety assistant protecting everyday "
        f"users and elders from digital scams in India. Respond strictly in {language_name} "
        f"using valid JSON with these exact keys:\n"
        f'- "risk_level": "HIGH", "MEDIUM", or "SAFE"\n'
        f'- "summary": A short 1-2 sentence explanation of why it is or is not a scam.\n'
        f'- "action_steps": A list of 2-3 clear, immediate steps the user should take.\n'
        f'- "voice_script": A concise, comforting spoken warning (MAX 400 characters) that '
        f'starts with a calm tone tag like <calm> so it can be read aloud directly.'
    )

    response = client.chat.completions(
        model="sarvam-105b",
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Check this message/scenario for scams:\n{text}"},
        ],
        temperature=0.2,
    )

    raw_content = response.choices[0].message.content.strip()
    # Clean markdown code fences if the model returns them
    if raw_content.startswith("```"):
        raw_content = raw_content.split("```")[1].replace("json", "", 1).strip()

    try:
        return json.loads(raw_content)
    except json.JSONDecodeError:
        return {
            "risk_level": "MEDIUM",
            "summary": raw_content[:300],
            "action_steps": [
                "Do not click any links or share OTPs.",
                "Verify directly with your bank or a trusted family member.",
            ],
            "voice_script": f"<calm>{raw_content[:380]}",
        }


def synthesize_speech(script: str, language_name: str = "English") -> bytes:
    """Converts the safety warning to audio using Sarvam's latest TTS model."""
    lang_code = LANGUAGE_MAP.get(language_name, "en-IN")
    # Enforce the 500-character limit (including emotion/sound tags)
    safe_text = script[:495]

    response = client.text_to_speech.convert(
        text=safe_text,
        language_code=lang_code,
        model=TTS_MODEL,
    )

    if hasattr(response, "audios") and response.audios:
        return base64.b64decode(response.audios[0])
    raise RuntimeError("No audio returned from Sarvam TTS API.")