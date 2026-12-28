import hashlib
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import streamlit as st

from services.extended_pipeline import (
    dictate_incident_report,
    parse_document_with_doc_ai,
    run_token_factory_consensus,
)
from services.forensics import (
    build_family_alert_text,
    merge_verdicts,
    run_forensic_scan,
)
from services.sarvam_pipeline import (
    CODE_TO_LANGUAGE,
    LANGUAGE_MAP,
    analyze_scam,
    classify_with_prism,
    ensure_language,
    get_model_config,
    has_api_key,
    synthesize_speech,
    transcribe_audio,
    translate_text,
)

IST = timezone(timedelta(hours=5, minutes=30))

st.set_page_config(
    page_title="KavachVoice | Cyber-Safety Shield",
    page_icon="🛡️",
    layout="wide",
)

st.markdown(
    """
    <style>
    .verdict-high {
        padding: 1rem 1.2rem;
        border-radius: 0.75rem;
        background: rgba(220, 38, 38, 0.12);
        border: 1px solid rgba(220, 38, 38, 0.45);
        margin-bottom: 0.75rem;
    }
    .verdict-medium {
        padding: 1rem 1.2rem;
        border-radius: 0.75rem;
        background: rgba(217, 119, 6, 0.12);
        border: 1px solid rgba(217, 119, 6, 0.45);
        margin-bottom: 0.75rem;
    }
    .verdict-safe {
        padding: 1rem 1.2rem;
        border-radius: 0.75rem;
        background: rgba(22, 163, 74, 0.12);
        border: 1px solid rgba(22, 163, 74, 0.45);
        margin-bottom: 0.75rem;
    }
    .helpline-box {
        padding: 0.85rem 1rem;
        border-radius: 0.65rem;
        background: rgba(59, 130, 246, 0.10);
        border: 1px solid rgba(59, 130, 246, 0.35);
        font-size: 0.92rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

PRESET_SCAMS: Dict[str, str] = {
    "🚨 KYC Phishing": (
        "Your bank KYC is expired! Click bit.ly/kyc-now or your account will be blocked in 2 hours."
    ),
    "💸 UPI Refund Scam": (
        "Dear customer, Rs. 4,500 cashback is pending. Scan this QR code and enter your UPI PIN to receive the refund."
    ),
    "👮 Digital Arrest": (
        "This is Mumbai Cyber Crime Police. A parcel with illegal items is linked to your Aadhaar. "
        "Join this video call immediately or you will be arrested."
    ),
    "⚡ Power Cut Threat": (
        "URGENT: Your electricity power will be disconnected tonight at 9:30 PM because your previous month "
        "bill was not updated. Call officer at 9876543210 immediately."
    ),
    "✅ Safe Bank Alert": (
        "Your A/c XX4321 is debited for INR 500.00 on 26-Dec-26 at Swiggy. Available balance is INR 12,450.00. "
        "If not done by you, call your bank's official toll-free number printed on the back of your card."
    ),
}

EXT_TO_MIME = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
}

st.session_state.setdefault("scam_input", "")
st.session_state.setdefault("input_source", "text")
st.session_state.setdefault("selected_preset", "")
st.session_state.setdefault("audio_cache", {})
st.session_state.setdefault("last_voice_hash", "")
st.session_state.setdefault("voice_transcript", "")
st.session_state.setdefault("doc_text", "")
st.session_state.setdefault("doc_meta", None)
st.session_state.setdefault("dictate_result", None)
st.session_state.setdefault("last_dictate_hash", "")
st.session_state.setdefault("latest_result", None)
st.session_state.setdefault("scan_history", [])
st.session_state.setdefault("family_alerts", {})
st.session_state.setdefault("scan_counter", 0)


def _select_preset(label: str, text: str) -> None:
    st.session_state["scam_input"] = text
    st.session_state["selected_preset"] = label
    st.session_state["input_source"] = "text"


def _on_text_change() -> None:
    if st.session_state["scam_input"].strip():
        st.session_state["input_source"] = "text"
        st.session_state["selected_preset"] = ""


def _clear_inputs() -> None:
    st.session_state["scam_input"] = ""
    st.session_state["selected_preset"] = ""
    st.session_state["voice_transcript"] = ""
    st.session_state["doc_text"] = ""
    st.session_state["doc_meta"] = None
    st.session_state["latest_result"] = None
    st.session_state["input_source"] = "text"


models = get_model_config()
with st.sidebar:
    st.header("🛡️ KavachVoice Stack")
    st.caption(
        f"**STT:** `{models['stt']}` (Saaras)  \n"
        f"**OCR:** Sarvam Vision (Document AI)  \n"
        f"**Triage:** `{models['prism']}` (Sarvam Prism)  \n"
        f"**LLM:** `{models['llm']}` (Sarvam 105B)  \n"
        f"**2nd Opinion:** `{models['tf']}` (Token Factory)  \n"
        f"**Dictate:** `dictate-v1` (1930 Complaint)  \n"
        f"**Translate:** `{models['translate']}` (Mayura)  \n"
        f"**TTS:** `{models['tts']}` (Bulbul)  \n"
        "**Engine:** 0 ms IoC Forensic Pre-Scanner"
    )
    st.caption(
        "**Platform Artifacts (`/artifacts/`):** Voice Agents helpline · "
        "Content Studio dubbing · Indus Cowork safety briefer"
    )

    if not has_api_key():
        st.warning(
            "`SARVAM_API_KEY` not detected. Running in offline forensic-only mode."
        )

    st.divider()
    st.subheader("🆘 India Cyber Helpline")
    st.markdown(
        """
        <div class="helpline-box">
        <strong>Lost money or shared an OTP?</strong><br>
        • Call <strong>1930</strong> immediately (National Cyber Crime Helpline)<br>
        • File at <strong>cybercrime.gov.in</strong><br>
        • Call your bank's official back-of-card number to freeze cards/UPI.
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.divider()
    sidebar_stats = st.empty()

    st.divider()
    st.caption(
        "Built for the **Sarvam Year-End Hackathon**. Messages stay strictly in "
        "session memory — no external message database."
    )

st.title("🛡️ KavachVoice")
st.caption(
    "Full-stack multilingual cyber-safety shield across 11 Indian languages — "
    "IoC Forensics + Saaras + Document AI + Sarvam Prism + Sarvam 105B + Token Factory + Dictate + Mayura + Bulbul."
)

top_col1, top_col2 = st.columns([2, 1])
with top_col1:
    language = st.selectbox("Choose your preferred language", list(LANGUAGE_MAP.keys()))
with top_col2:
    auto_translate_input = st.checkbox(
        "Auto-detect & translate input (Mayura)",
        value=False,
        help="Useful if someone sent you a message in a different Indian language.",
    )

st.markdown("**Try an instant scenario (one click):**")
preset_cols = st.columns(len(PRESET_SCAMS))
for col, (label, sample_text) in zip(preset_cols, PRESET_SCAMS.items()):
    col.button(
        label,
        key=f"preset_{label}",
        width="stretch",
        on_click=_select_preset,
        args=(label, sample_text),
    )

tab_text, tab_voice, tab_doc, tab_dictate = st.tabs(
    [
        "📝 Paste Message",
        "🎙️ Speak Query (Saaras)",
        "📄 Upload PDF / Notice (Doc AI)",
        "📋 Dictate 1930 Complaint",
    ]
)

with tab_text:
    st.text_area(
        "Suspicious SMS, WhatsApp message, or call scenario:",
        key="scam_input",
        on_change=_on_text_change,
        placeholder="Paste any suspicious SMS/WhatsApp message or click one of the scenario buttons above...",
        height=120,
    )

with tab_voice:
    audio_data = st.audio_input(
        "Tap to record details of a suspicious call or message",
        key="voice_query_audio",
    )
    if audio_data is not None:
        raw_bytes = audio_data.getvalue()
        voice_hash = hashlib.sha256(raw_bytes).hexdigest()
        cache_key = f"{language}:{voice_hash}"
        if cache_key in st.session_state["audio_cache"]:
            transcript = st.session_state["audio_cache"][cache_key]
        else:
            with st.spinner(f"Transcribing with Saaras ({models['stt']})..."):
                try:
                    transcript = transcribe_audio(raw_bytes, language)
                    st.session_state["audio_cache"][cache_key] = transcript
                except Exception as exc:
                    transcript = ""
                    st.error(f"Could not transcribe audio: {exc}")

        if transcript:
            st.session_state["voice_transcript"] = transcript
            if voice_hash != st.session_state["last_voice_hash"]:
                st.session_state["input_source"] = "voice"
                st.session_state["last_voice_hash"] = voice_hash
            st.info(f"**Transcript ({language}):** {transcript}")

with tab_doc:
    st.caption(
        "Upload a suspicious electricity bill, fake police 'Digital Arrest' notice, or payment screenshot "
        "(PDF / PNG / JPG, up to 10 pages) to parse with **Sarvam Document AI** and run full scam triage."
    )
    uploaded_doc = st.file_uploader(
        "Upload suspicious PDF or image screenshot",
        type=["pdf", "png", "jpg", "jpeg"],
        key="doc_ai_uploader",
    )
    if uploaded_doc is not None:
        extract_btn = st.button(
            "📄 Extract Text with Document AI",
            key="extract_doc_btn",
            width="stretch",
        )
        if extract_btn:
            if not has_api_key():
                st.warning("Configure SARVAM_API_KEY to run Sarvam Document AI.")
            else:
                ext = uploaded_doc.name.rsplit(".", 1)[-1].lower()
                mime = uploaded_doc.type or EXT_TO_MIME.get(ext, "application/pdf")
                with st.spinner("Parsing document with Sarvam Vision (Document AI)..."):
                    try:
                        doc_res = parse_document_with_doc_ai(
                            file_bytes=uploaded_doc.getvalue(),
                            filename=uploaded_doc.name,
                            mime_type=mime,
                            language_name=language,
                        )
                        st.session_state["doc_text"] = doc_res["markdown"]
                        st.session_state["doc_meta"] = {
                            "filename": uploaded_doc.name,
                            "job_id": doc_res["job_id"],
                            "status": doc_res["status"],
                        }
                        st.session_state["input_source"] = "doc"
                        if doc_res["markdown"]:
                            st.success(
                                f"Extracted {len(doc_res['markdown'])} chars from **{uploaded_doc.name}** "
                                f"(job `{doc_res['job_id']}`). Click **Check for Scam** below!"
                            )
                        else:
                            st.warning(
                                "Document parsed cleanly, but no readable text was found."
                            )
                    except Exception as exc:
                        st.error(f"Document AI parsing failed: {exc}")

    if st.session_state["doc_text"]:
        meta = st.session_state["doc_meta"] or {}
        st.text_area(
            f"Extracted Markdown ({meta.get('filename', 'document')}):",
            value=st.session_state["doc_text"],
            height=130,
            disabled=True,
        )

with tab_dictate:
    st.caption(
        "Speak what happened (up to 30 seconds, in any supported Indian language). "
        "**Sarvam Dictate** strips filler words and formats a clean **1930 / cybercrime.gov.in** complaint draft."
    )
    incident_audio = st.audio_input(
        "Record your incident statement (<=30s)",
        key="dictate_complaint_audio",
    )
    if incident_audio is not None:
        inc_bytes = incident_audio.getvalue()
        inc_hash = f"{language}:{hashlib.sha256(inc_bytes).hexdigest()}"
        if inc_hash != st.session_state["last_dictate_hash"]:
            if not has_api_key():
                st.warning("Configure SARVAM_API_KEY to use Sarvam Dictate.")
            else:
                with st.spinner(
                    "Cleaning statement & building 1930 draft with Sarvam Dictate..."
                ):
                    try:
                        d_res = dictate_incident_report(
                            inc_bytes, language_name=language
                        )
                        st.session_state["dictate_result"] = d_res
                        st.session_state["last_dictate_hash"] = inc_hash
                    except Exception as exc:
                        st.error(f"Dictate failed: {exc}")

    d_res = st.session_state.get("dictate_result")
    if d_res:
        st.success(f"Draft generated via `{d_res['model']}` (`{d_res['language']}`).")
        if d_res.get("degraded"):
            st.warning(
                f"Dictate finishing degraded ({d_res['degraded']}); showing raw transcript."
            )
        st.code(d_res["draft_text"], language=None)
        if d_res.get("structured"):
            with st.expander("Structured JSON output (`output_rules`)"):
                st.json(d_res["structured"])
        st.download_button(
            "⬇️ Download 1930 Complaint Draft (.txt)",
            data=d_res["draft_text"],
            file_name="kavachvoice_1930_complaint_draft.txt",
            mime="text/plain",
        )

# Resolve active query cleanly without stale overwrites
if st.session_state["input_source"] == "doc" and st.session_state["doc_text"]:
    active_query = st.session_state["doc_text"].strip()
    meta_name = (st.session_state["doc_meta"] or {}).get("filename", "document")
    active_label = f"📄 Document AI: {meta_name}"
elif (
    st.session_state["input_source"] == "voice"
    and st.session_state["voice_transcript"]
):
    active_query = st.session_state["voice_transcript"].strip()
    active_label = "🎙️ Voice transcript (Saaras)"
else:
    active_query = st.session_state["scam_input"].strip()
    active_label = (
        f"Preset: {st.session_state['selected_preset']}"
        if st.session_state["selected_preset"]
        else "📝 Text message"
    )

if active_query:
    st.caption(f"Ready to analyze **{active_label}** ({len(active_query)} chars)")

btn_col1, btn_col2 = st.columns([4, 1])
run_scan = btn_col1.button("🔍 Check for Scam", type="primary", width="stretch")
btn_col2.button("Clear", width="stretch", on_click=_clear_inputs)

if run_scan:
    if not active_query:
        st.warning(
            "Click a scenario button, paste a message, speak a query, or upload a PDF/image first."
        )
    else:
        t_start = time.perf_counter()
        detected_lang_name = ""
        analysis_input = active_query
        prism_result = None
        prism_ms = 0
        tf_result = None
        tf_ms = 0
        llm_result = None
        llm_error = ""
        audio_bytes = None
        tts_error = ""

        with st.status(
            "Running KavachVoice hybrid multi-model pipeline...", expanded=True
        ) as status:
            # Step 1: Deterministic Forensic Pre-Scan
            t0 = time.perf_counter()
            forensic = run_forensic_scan(active_query)
            forensic_ms = int((time.perf_counter() - t0) * 1000)
            st.write(
                f"1. **Forensic Pre-Scan:** `{forensic['forensic_score']}/100` "
                f"({len(forensic['signals'])} indicators, `{forensic_ms} ms`)"
            )

            # Step 2: Optional Mayura Auto-Detect & Translation
            if auto_translate_input and has_api_key():
                try:
                    t0 = time.perf_counter()
                    tr = translate_text(
                        active_query,
                        target_language_name="English",
                        source_language_name="auto",
                    )
                    src_code = tr.get("source_language_code", "auto")
                    detected_lang_name = CODE_TO_LANGUAGE.get(src_code, src_code)
                    translated_en = tr.get("translated_text", "")
                    if translated_en and translated_en != active_query:
                        forensic = run_forensic_scan(f"{active_query}\n{translated_en}")
                        analysis_input = (
                            f"Original ({detected_lang_name}): {active_query}\n"
                            f"English translation (Mayura): {translated_en}"
                        )
                    st.write(
                        f"2. **Mayura Language Detection:** `{detected_lang_name}` "
                        f"(`{int((time.perf_counter() - t0) * 1000)} ms`)"
                    )
                except Exception as exc:
                    st.write(f"2. **Mayura Translation skipped:** {exc}")
            else:
                st.write(
                    "2. **Mayura Cross-Lingual Input:** Skipped (available below for family alerts)"
                )

            # Step 3: Sarvam Prism Calibrated Risk Triage
            if has_api_key():
                t0 = time.perf_counter()
                try:
                    prism_result = classify_with_prism(
                        analysis_input, forensic_context=forensic
                    )
                    prism_ms = int((time.perf_counter() - t0) * 1000)
                    st.write(f"3. **Sarvam Prism Triage:** Completed (`{prism_ms} ms`)")
                except Exception as exc:
                    st.write(f"3. **Sarvam Prism skipped:** {exc}")
            else:
                st.write("3. **Sarvam Prism skipped** (offline mode).")

            # Step 4: Sarvam 105B Deep Reasoning (with retry & explicit source tracking)
            if has_api_key():
                t0 = time.perf_counter()
                try:
                    llm_result = analyze_scam(
                        analysis_input,
                        language_name=language,
                        forensic_context=forensic,
                    )
                    llm_ms = int((time.perf_counter() - t0) * 1000)
                    src_tag = (
                        "Sarvam 105B"
                        if llm_result.get("analysis_source") == "llm"
                        else f"Fallback ({llm_result.get('fallback_reason', 'parse')})"
                    )
                    st.write(
                        f"4. **{src_tag} Verdict:** `{llm_result['risk_level']}` "
                        f"— *{llm_result['scam_type']}* (`{llm_ms} ms`)"
                    )
                except Exception as exc:
                    llm_error = str(exc)
                    st.write(
                        f"4. **Sarvam 105B unavailable** — falling back to Forensic Engine: `{llm_error}`"
                    )
            else:
                llm_error = "SARVAM_API_KEY not configured."
                st.write(
                    "4. **Sarvam 105B skipped** (offline mode) — using Forensic Engine."
                )

            merged = merge_verdicts(forensic, llm_result)

            # Step 5: Token Factory Independent Second Opinion (glm5.3-flash)
            if has_api_key():
                t0 = time.perf_counter()
                try:
                    tf_result = run_token_factory_consensus(
                        analysis_input,
                        primary_risk=merged["final_level"],
                        forensic_context=forensic,
                    )
                    tf_ms = int((time.perf_counter() - t0) * 1000)
                    if tf_result.get("parse_ok", True):
                        agree_txt = (
                            "AGREE"
                            if tf_result["agrees_with_primary"]
                            else "SPLIT OPINION"
                        )
                    else:
                        agree_txt = "UNPARSED OUTPUT"
                    st.write(
                        f"5. **Token Factory ({tf_result['model']}):** "
                        f"`{tf_result['risk_level']}` — *{agree_txt}* (`{tf_ms} ms`)"
                    )
                except Exception as exc:
                    st.write(f"5. **Token Factory skipped:** {exc}")
            else:
                st.write("5. **Token Factory skipped** (offline mode).")

            # Build normalized display fields
            if llm_result:
                scam_type = llm_result["scam_type"]
                summary = llm_result["summary"]
                red_flags = llm_result["red_flags"]
                action_steps = llm_result["action_steps"]
                voice_script = llm_result["voice_script"]
                analysis_source = llm_result.get("analysis_source", "llm")
            else:
                analysis_source = "forensic_only"
                scam_type = (
                    forensic["categories"][0]
                    if forensic["categories"]
                    else "Routine Message"
                )
                summary = (
                    "; ".join(forensic["signals"][:2])
                    if forensic["signals"]
                    else "No suspicious links, payment traps, or urgency patterns were detected locally."
                )
                red_flags = forensic["signals"][:4]
                action_steps = (
                    [
                        "Do not click links, scan QR codes, or share OTPs/UPI PINs.",
                        "Verify independently via official branch/app or call 1930 if money is at risk.",
                    ]
                    if merged["final_level"] != "SAFE"
                    else [
                        "Stay cautious and never share OTPs or PINs with unknown callers."
                    ]
                )
                if has_api_key() and language != "English":
                    scam_type = ensure_language(scam_type, language)
                    summary = ensure_language(summary, language)
                    red_flags = [ensure_language(f, language) for f in red_flags]
                    action_steps = [ensure_language(s, language) for s in action_steps]
                voice_script = summary[:360]

            # Step 6: Bulbul Calm Spoken Warning
            if has_api_key() and voice_script:
                t0 = time.perf_counter()
                try:
                    audio_bytes = synthesize_speech(voice_script, language)
                    tts_ms = int((time.perf_counter() - t0) * 1000)
                    st.write(f"6. **Bulbul Voice Warning:** Generated (`{tts_ms} ms`)")
                except Exception as exc:
                    tts_error = str(exc)
                    st.write(f"6. **Bulbul Audio skipped:** {tts_error}")
            else:
                st.write("6. **Bulbul Audio:** Skipped (no API key or script)")

            total_ms = int((time.perf_counter() - t_start) * 1000)
            status.update(
                label=(
                    f"Analysis complete in {total_ms} ms — "
                    f"{merged['final_level']} ({merged['combined_score']}/100)"
                ),
                state="complete",
                expanded=False,
            )

        st.session_state["scan_counter"] += 1
        scan_id = st.session_state["scan_counter"]

        alert_text = build_family_alert_text(
            scam_type=scam_type,
            final_level=merged["final_level"],
            combined_score=merged["combined_score"],
            summary=summary,
            action_steps=action_steps,
            iocs=forensic["iocs"],
        )

        ist_stamp = datetime.now(IST).strftime("%H:%M:%S IST")
        record = {
            "scan_id": scan_id,
            "timestamp": ist_stamp,
            "source_label": active_label,
            "analysis_source": analysis_source,
            "language": language,
            "detected_lang": detected_lang_name,
            "query": active_query,
            "forensic": forensic,
            "prism_result": prism_result,
            "prism_ms": prism_ms,
            "tf_result": tf_result,
            "tf_ms": tf_ms,
            "merged": merged,
            "scam_type": scam_type,
            "summary": summary,
            "red_flags": red_flags,
            "action_steps": action_steps,
            "voice_script": voice_script,
            "audio_bytes": audio_bytes,
            "tts_error": tts_error,
            "llm_error": llm_error,
            "alert_text": alert_text,
            "latency_ms": total_ms,
        }
        st.session_state["latest_result"] = record
        consensus_label = (
            "Unparsed"
            if (tf_result and not tf_result.get("parse_ok", True))
            else (
                "2/2 Agree"
                if (tf_result and tf_result["agrees_with_primary"])
                else (f"Split ({tf_result['risk_level']})" if tf_result else "—")
            )
        )
        st.session_state["scan_history"].insert(
            0,
            {
                "Time (IST)": record["timestamp"],
                "Level": merged["final_level"],
                "Score": f"{merged['combined_score']}/100",
                "Category": scam_type,
                "Engine": analysis_source,
                "Consensus": consensus_label,
                "Language": language,
                "Snippet": active_query[:55]
                + ("..." if len(active_query) > 55 else ""),
            },
        )

result = st.session_state.get("latest_result")
if result:
    st.divider()
    merged = result["merged"]
    level = merged["final_level"]
    score = merged["combined_score"]
    forensic = result["forensic"]
    tf_res = result.get("tf_result")

    if result["language"] != language:
        sw_col1, sw_col2 = st.columns([3, 1])
        sw_col1.info(
            f"Showing result in **{result['language']}**. You selected **{language}** above."
        )
        if sw_col2.button(
            f"🔊 Switch to {language}",
            key=f"switch_lang_{result['scan_id']}_{language}",
            width="stretch",
        ):
            if not has_api_key():
                st.warning("Configure SARVAM_API_KEY to translate and regenerate audio.")
            else:
                with st.spinner(f"Translating & speaking in {language}..."):
                    src_lang = result["language"]
                    new_summary = ensure_language(
                        result["summary"], language, src_lang, force=True
                    )
                    new_voice = ensure_language(
                        result["voice_script"], language, src_lang, force=True
                    )
                    new_steps = [
                        ensure_language(s, language, src_lang, force=True)
                        for s in result["action_steps"]
                    ]
                    new_flags = [
                        ensure_language(f, language, src_lang, force=True)
                        for f in result["red_flags"]
                    ]
                    new_scam_type = ensure_language(
                        result["scam_type"], language, src_lang, force=True
                    )
                    new_audio = None
                    new_tts_err = ""
                    try:
                        new_audio = synthesize_speech(new_voice, language)
                    except Exception as tts_exc:
                        new_tts_err = str(tts_exc)

                    result.update(
                        {
                            "language": language,
                            "scam_type": new_scam_type,
                            "summary": new_summary,
                            "red_flags": new_flags,
                            "action_steps": new_steps,
                            "voice_script": new_voice[:480],
                            "audio_bytes": new_audio,
                            "tts_error": new_tts_err,
                            "alert_text": build_family_alert_text(
                                scam_type=new_scam_type,
                                final_level=result["merged"]["final_level"],
                                combined_score=result["merged"]["combined_score"],
                                summary=new_summary,
                                action_steps=new_steps,
                                iocs=result["forensic"]["iocs"],
                            ),
                        }
                    )
                    st.session_state["latest_result"] = result
                    st.rerun()

    if level == "HIGH":
        st.markdown(
            f'<div class="verdict-high"><h3>🚨 HIGH RISK — Likely a Scam ({score}/100)</h3>'
            f'<strong>Detected Pattern:</strong> {result["scam_type"]}</div>',
            unsafe_allow_html=True,
        )
    elif level == "SAFE":
        st.markdown(
            f'<div class="verdict-safe"><h3>✅ SAFE — No Scam Indicators ({score}/100)</h3>'
            f'<strong>Assessment:</strong> {result["scam_type"]}</div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f'<div class="verdict-medium"><h3>⚠️ MEDIUM RISK — Proceed with Caution ({score}/100)</h3>'
            f'<strong>Detected Pattern:</strong> {result["scam_type"]}</div>',
            unsafe_allow_html=True,
        )

    if tf_res:
        if not tf_res.get("parse_ok", True):
            st.info(
                f"ℹ️ **Token Factory (`{tf_res['model']}`, `{result.get('tf_ms', 0)} ms`):** "
                f"returned non-standard output — {tf_res['reason']}"
            )
        elif tf_res["agrees_with_primary"]:
            st.success(
                f"🤝 **Multi-Model Consensus (`2/2` Agree `{level}`):** "
                f"`{models['llm']}` + Token Factory `{tf_res['model']}` (`{result.get('tf_ms', 0)} ms`) — {tf_res['reason']}"
            )
        else:
            st.warning(
                f"⚖️ **Split Verdict:** Primary=`{level}`, "
                f"Token Factory `{tf_res['model']}`=`{tf_res['risk_level']}` — {tf_res['reason']}"
            )

    if merged.get("override_applied"):
        st.info(
            "🛡️ **Hybrid Guardrail Active:** Deterministic IoC rules elevated this risk level "
            "so high-risk links or payment lures are never mistakenly marked safe."
        )

    if result.get("llm_error"):
        st.warning(f"AI service note: {result['llm_error']}")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Combined Risk Score", f"{score} / 100")
    m2.metric("Forensic Pre-Scan", f"{forensic['forensic_score']} / 100")
    m3.metric("Output Language", result["language"])
    m4.metric("Pipeline Latency", f"{result['latency_ms']} ms")
    st.progress(score / 100.0)

    left, right = st.columns(2)
    with left:
        st.subheader("Why?")
        st.write(result["summary"])
        if result["red_flags"]:
            st.markdown("**Red Flags Spotted:**")
            for flag in result["red_flags"]:
                st.markdown(f"- {flag}")

    with right:
        st.subheader("What to do right now")
        for step in result["action_steps"]:
            st.markdown(f"- {step}")
        if level in {"HIGH", "MEDIUM"}:
            st.error(
                "📞 **India Cyber Helpline:** Call **1930** or report at **cybercrime.gov.in**"
            )

    if result["audio_bytes"]:
        st.subheader(f"🔊 Spoken Safety Warning ({result['language']} — Bulbul)")
        st.audio(result["audio_bytes"], format="audio/wav", autoplay=True)
    elif result["tts_error"]:
        st.warning(f"Could not generate audio playback: {result['tts_error']}")

    with st.expander(
        "🔎 Forensic Evidence, Sarvam Prism & Consensus Telemetry",
        expanded=(level == "HIGH"),
    ):
        iocs = forensic["iocs"]
        ic1, ic2, ic3 = st.columns(3)
        ic1.markdown(
            "**Suspicious Links / APKs:**  \n"
            + (", ".join(f"`{x}`" for x in iocs["suspicious_links"]) or "_None_")
        )
        ic2.markdown(
            "**Phone Numbers:**  \n"
            + (", ".join(f"`{x}`" for x in iocs["phones"]) or "_None_")
        )
        ic3.markdown(
            "**UPI IDs / Amounts:**  \n"
            + (
                ", ".join(f"`{x}`" for x in (iocs["upi_ids"] + iocs["amounts"]))
                or "_None_"
            )
        )
        if forensic["signals"]:
            st.markdown("**Heuristic Rules Triggered:**")
            for sig in forensic["signals"]:
                st.markdown(f"- {sig}")
        else:
            st.caption("No heuristic scam rules triggered.")

        if result.get("prism_result"):
            st.divider()
            st.markdown(
                f"**Sarvam Prism Calibrated Triage** "
                f"(`{result['prism_result']['model']}`, `{result.get('prism_ms', 0)} ms`):"
            )
            st.json(result["prism_result"]["answers"])

        if tf_res:
            st.divider()
            st.markdown(
                f"**Token Factory Second Opinion** (`{tf_res['model']}`, `{result.get('tf_ms', 0)} ms`): "
                f"`{tf_res['risk_level']}` — {tf_res['reason']}"
            )

    with st.expander(
        "👨‍👩‍👧 Warn a Family Member in Another Language (Mayura + Bulbul)"
    ):
        st.caption(
            "Translate this safety alert into your parent's or relative's preferred language "
            "using **Mayura** and hear it spoken aloud with **Bulbul**."
        )
        other_langs = [l for l in LANGUAGE_MAP.keys() if l != result["language"]]
        fc1, fc2 = st.columns([2, 1])
        target_lang = fc1.selectbox(
            "Relative's language", other_langs, key="relative_lang"
        )
        generate_family = fc2.button("Translate & Speak", width="stretch")

        fam_key = f"{result['scan_id']}:{target_lang}"
        if generate_family:
            if not has_api_key():
                st.warning("Configure SARVAM_API_KEY to enable Mayura translation.")
            else:
                with st.spinner(
                    f"Translating via Mayura & speaking via Bulbul ({target_lang})..."
                ):
                    try:
                        tr_res = translate_text(
                            result["alert_text"],
                            target_language_name=target_lang,
                            source_language_name=result["language"],
                        )
                        translated_alert = tr_res["translated_text"]
                        fam_audio = None
                        try:
                            first_step = (
                                result["action_steps"][0]
                                if result["action_steps"]
                                else ""
                            )
                            spoken_source = f"{result['summary']} {first_step}".strip()
                            spoken_tr = ensure_language(
                                spoken_source,
                                target_lang,
                                result["language"],
                                force=True,
                            )
                            if spoken_tr.strip():
                                fam_audio = synthesize_speech(
                                    spoken_tr[:360], target_lang
                                )
                        except Exception:
                            fam_audio = None
                        st.session_state["family_alerts"][fam_key] = {
                            "text": translated_alert,
                            "audio": fam_audio,
                        }
                    except Exception as exc:
                        st.error(f"Mayura translation failed: {exc}")

        if fam_key in st.session_state["family_alerts"]:
            fam_payload = st.session_state["family_alerts"][fam_key]
            st.info(fam_payload["text"])
            if fam_payload["audio"]:
                st.audio(fam_payload["audio"], format="audio/wav")

    with st.expander("📤 Share Alert or Download Safety Report"):
        st.caption("Click the copy icon on the right to paste directly into WhatsApp/SMS:")
        st.code(result["alert_text"], language=None)
        st.download_button(
            label="⬇️ Download Safety Report (.txt)",
            data=result["alert_text"],
            file_name=f"kavachvoice_report_{result['scan_id']}.txt",
            mime="text/plain",
        )

if st.session_state["scan_history"]:
    with st.expander(
        f"📊 Session Scan History ({len(st.session_state['scan_history'])})"
    ):
        st.dataframe(
            st.session_state["scan_history"], width="stretch", hide_index=True
        )

with sidebar_stats.container():
    history: List[Dict[str, Any]] = st.session_state["scan_history"]
    high_count = sum(1 for h in history if h.get("Level") == "HIGH")
    c1, c2 = st.columns(2)
    c1.metric("Scans", len(history))
    c2.metric("High Risk", high_count)
    if history and st.button("🗑️ Clear History", width="stretch"):
        st.session_state["scan_history"] = []
        st.session_state["latest_result"] = None
        st.session_state["family_alerts"] = {}
        st.rerun()

artifact_specs = [
    (
        "📞 Voice Agents — Elders' Helpline",
        Path("artifacts/voice_agent/system_prompt.md"),
    ),
    (
        "🎬 Content Studio — Multilingual Dubbing",
        Path("artifacts/content_studio/README.md"),
    ),
    (
        "🤝 Indus Cowork — Family Safety Briefer",
        Path("artifacts/cowork/workflow.md"),
    ),
]
existing_artifacts = [(title, p) for title, p in artifact_specs if p.exists()]
if existing_artifacts:
    with st.expander(
        f"🧩 Companion Sarvam Platform Artifacts ({len(existing_artifacts)}/3)"
    ):
        for title, path in existing_artifacts:
            st.markdown(f"#### {title}")
            st.markdown(path.read_text(encoding="utf-8", errors="replace"))
            for img in sorted(
                p
                for p in path.parent.iterdir()
                if p.is_file() and p.suffix.lower() in {".png", ".jpg", ".jpeg"}
            ):
                st.image(str(img), caption=img.name, width="stretch")