import hashlib
import time
from datetime import datetime
from typing import Any, Dict, List

import streamlit as st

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

st.set_page_config(
    page_title="KavachVoice | Cyber-Safety Shield",
    page_icon="🛡️",
    layout="wide",
)

# Theme-safe styling (works cleanly in both light & dark modes)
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

# Initialize session state safely
st.session_state.setdefault("scam_input", "")
st.session_state.setdefault("input_source", "text")
st.session_state.setdefault("selected_preset", "")
st.session_state.setdefault("audio_cache", {})
st.session_state.setdefault("voice_transcript", "")
st.session_state.setdefault("latest_result", None)
st.session_state.setdefault("scan_history", [])
st.session_state.setdefault("family_alerts", {})
st.session_state.setdefault("scan_counter", 0)


def _select_preset(label: str, text: str) -> None:
    st.session_state["scam_input"] = text
    st.session_state["selected_preset"] = label
    st.session_state["input_source"] = "text"


def _clear_inputs() -> None:
    st.session_state["scam_input"] = ""
    st.session_state["selected_preset"] = ""
    st.session_state["voice_transcript"] = ""
    st.session_state["latest_result"] = None


# Sidebar: Architecture, Emergency Info & Session Metrics placeholder
models = get_model_config()
with st.sidebar:
    st.header("🛡️ KavachVoice Stack")
    st.caption(
        f"**STT:** `{models['stt']}` (Saaras)  \n"
        f"**Triage:** `{models['prism']}` (Sarvam Prism)  \n"
        f"**LLM:** `{models['llm']}` (Sarvam 105B)  \n"
        f"**Translate:** `{models['translate']}` (Mayura)  \n"
        f"**TTS:** `{models['tts']}` (Bulbul)  \n"
        "**Engine:** Hybrid IoC Forensic Pre-Scanner"
    )

    if not has_api_key():
        st.warning("`SARVAM_API_KEY` not detected. Running in offline forensic-only mode.")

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
        "Built for the **Sarvam Year-End Hackathon**. Messages are analyzed on demand "
        "in session memory and never stored in a database."
    )

# Main Header
st.title("🛡️ KavachVoice")
st.caption(
    "Hybrid multilingual cyber-safety shield — deterministic IoC forensics + "
    "Saaras STT + Sarvam Prism + Sarvam 105B + Mayura Translate + Bulbul TTS across 11 languages."
)

# Language & Quick Test Strip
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

# Input Tabs
tab_text, tab_voice = st.tabs(["📝 Paste Message / Text", "🎙️ Speak Your Query"])

with tab_text:
    st.text_area(
        "Suspicious SMS, WhatsApp message, or call scenario:",
        key="scam_input",
        placeholder="Paste any suspicious SMS/WhatsApp message or click one of the scenario buttons above...",
        height=120,
    )
    if st.session_state["scam_input"].strip():
        st.session_state["input_source"] = "text"

with tab_voice:
    audio_data = st.audio_input("Tap to record details of a suspicious call or message")
    if audio_data is not None:
        raw_bytes = audio_data.getvalue()
        cache_key = f"{language}:{hashlib.sha256(raw_bytes).hexdigest()}"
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
            st.session_state["input_source"] = "voice"
            st.info(f"**Transcript ({language}):** {transcript}")

# Resolve active query explicitly (prevents stale text overwriting voice)
if st.session_state["input_source"] == "voice" and st.session_state["voice_transcript"]:
    active_query = st.session_state["voice_transcript"].strip()
    active_label = "🎙️ Voice transcript"
else:
    active_query = st.session_state["scam_input"].strip()
    active_label = (
        f"Preset: {st.session_state['selected_preset']}"
        if st.session_state["selected_preset"]
        else "📝 Text message"
    )

if active_query:
    st.caption(f"Ready to analyze **{active_label}** ({len(active_query)} chars)")

# Action Row
btn_col1, btn_col2 = st.columns([4, 1])
run_scan = btn_col1.button("🔍 Check for Scam", type="primary", width="stretch")
btn_col2.button("Clear", width="stretch", on_click=_clear_inputs)

if run_scan:
    if not active_query:
        st.warning("Click a scenario button above, paste a message, or record a voice query first.")
    else:
        t_start = time.perf_counter()
        detected_lang_name = ""
        analysis_input = active_query
        prism_result = None
        prism_ms = 0
        llm_result = None
        llm_error = ""
        audio_bytes = None
        tts_error = ""
        forensic_ms = 0
        llm_ms = 0
        tts_ms = 0

        with st.status("Running KavachVoice hybrid analysis pipeline...", expanded=True) as status:
            # Step 1: Deterministic Forensic Pre-Scan
            t0 = time.perf_counter()
            forensic = run_forensic_scan(active_query)
            forensic_ms = int((time.perf_counter() - t0) * 1000)
            st.write(
                f"1. **Forensic Pre-Scan:** `{forensic['forensic_score']}/100` "
                f"({len(forensic['signals'])} indicators, `{forensic_ms} ms`)"
            )

            # Step 2: Optional Mayura Auto-Detect & Cross-Lingual Translation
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
                        f"2. **Mayura Language Detection:** Detected `{detected_lang_name}` "
                        f"(`{int((time.perf_counter() - t0) * 1000)} ms`)"
                    )
                except Exception as exc:
                    st.write(f"2. **Mayura Translation skipped:** {exc}")
            else:
                st.write(
                    "2. **Mayura Cross-Lingual Input:** Skipped (available anytime below for family alerts)"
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

            # Step 4: Sarvam 105B Deep Reasoning
            if has_api_key():
                t0 = time.perf_counter()
                try:
                    llm_result = analyze_scam(
                        analysis_input,
                        language_name=language,
                        forensic_context=forensic,
                    )
                    llm_ms = int((time.perf_counter() - t0) * 1000)
                    st.write(
                        f"4. **Sarvam 105B Verdict:** `{llm_result['risk_level']}` "
                        f"— *{llm_result['scam_type']}* (`{llm_ms} ms`)"
                    )
                except Exception as exc:
                    llm_error = str(exc)
                    st.write(
                        f"4. **Sarvam 105B unavailable** — falling back to Forensic Engine: `{llm_error}`"
                    )
            else:
                llm_error = "SARVAM_API_KEY not configured."
                st.write("4. **Sarvam 105B skipped** (offline mode) — using Forensic Engine.")

            merged = merge_verdicts(forensic, llm_result)

            # Build normalized display fields
            if llm_result:
                scam_type = llm_result["scam_type"]
                summary = llm_result["summary"]
                red_flags = llm_result["red_flags"]
                action_steps = llm_result["action_steps"]
                voice_script = llm_result["voice_script"]
            else:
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
                    else ["Stay cautious and never share OTPs or PINs with unknown callers."]
                )
                if has_api_key() and language != "English":
                    scam_type = ensure_language(scam_type, language)
                    summary = ensure_language(summary, language)
                    red_flags = [ensure_language(f, language) for f in red_flags]
                    action_steps = [ensure_language(s, language) for s in action_steps]
                voice_script = summary[:360]

            # Step 5: Bulbul Calm Spoken Warning (auto-translated by Mayura if needed)
            if has_api_key() and voice_script:
                t0 = time.perf_counter()
                try:
                    audio_bytes = synthesize_speech(voice_script, language)
                    tts_ms = int((time.perf_counter() - t0) * 1000)
                    st.write(f"5. **Bulbul Voice Warning:** Generated (`{tts_ms} ms`)")
                except Exception as exc:
                    tts_error = str(exc)
                    st.write(f"5. **Bulbul Audio skipped:** {tts_error}")
            else:
                st.write("5. **Bulbul Audio:** Skipped (no API key or script)")

            total_ms = int((time.perf_counter() - t_start) * 1000)
            status.update(
                label=f"Analysis complete in {total_ms} ms — {merged['final_level']} ({merged['combined_score']}/100)",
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

        record = {
            "scan_id": scan_id,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "language": language,
            "detected_lang": detected_lang_name,
            "query": active_query,
            "forensic": forensic,
            "prism_result": prism_result,
            "prism_ms": prism_ms,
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
        st.session_state["scan_history"].insert(
            0,
            {
                "Time": record["timestamp"],
                "Level": merged["final_level"],
                "Score": f"{merged['combined_score']}/100",
                "Category": scam_type,
                "Language": language,
                "Snippet": active_query[:65] + ("..." if len(active_query) > 65 else ""),
            },
        )

# Render latest result OUTSIDE button click so Mayura/Switch/Download interactions persist
result = st.session_state.get("latest_result")
if result:
    st.divider()
    merged = result["merged"]
    level = merged["final_level"]
    score = merged["combined_score"]
    forensic = result["forensic"]

    # Instant 1-click re-translate & re-speak when user changes the language dropdown
    if result["language"] != language:
        sw_col1, sw_col2 = st.columns([3, 1])
        sw_col1.info(
            f"Showing result in **{result['language']}**. "
            f"You selected **{language}** above."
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

    if merged.get("override_applied"):
        st.info(
            "🛡️ **Hybrid Guardrail Active:** Deterministic IoC rules elevated this risk level "
            "so high-risk links or payment lures are never mistakenly marked safe."
        )

    if result.get("llm_error"):
        st.warning(f"AI service note: {result['llm_error']}")

    # Top KPI Metrics + Visual Progress Bar
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Combined Risk Score", f"{score} / 100")
    m2.metric("Forensic Pre-Scan", f"{forensic['forensic_score']} / 100")
    m3.metric("Output Language", result["language"])
    m4.metric("Pipeline Latency", f"{result['latency_ms']} ms")
    st.progress(score / 100.0)

    # Side-by-side Explanation & Action Steps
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
            st.error("📞 **India Cyber Helpline:** Call **1930** or report at **cybercrime.gov.in**")

    # Voice Warning Audio
    if result["audio_bytes"]:
        st.subheader(f"🔊 Spoken Safety Warning ({result['language']} — Bulbul)")
        st.audio(result["audio_bytes"], format="audio/wav", autoplay=True)
    elif result["tts_error"]:
        st.warning(f"Could not generate audio playback: {result['tts_error']}")

    # Technical Evidence / IoC Breakdown + Sarvam Prism Telemetry
    with st.expander("🔎 Forensic Evidence & Extracted Indicators (IoCs)", expanded=(level == "HIGH")):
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
            + (", ".join(f"`{x}`" for x in (iocs["upi_ids"] + iocs["amounts"])) or "_None_")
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

    # Cross-Language Family Alert Feature (Mayura + Bulbul)
    with st.expander("👨‍👩‍👧 Warn a Family Member in Another Language (Mayura + Bulbul)"):
        st.caption(
            "Translate this safety alert into your parent's or relative's preferred language "
            "using **Mayura** and hear it spoken aloud with **Bulbul**."
        )
        other_langs = [l for l in LANGUAGE_MAP.keys() if l != result["language"]]
        fc1, fc2 = st.columns([2, 1])
        target_lang = fc1.selectbox("Relative's language", other_langs, key="relative_lang")
        generate_family = fc2.button("Translate & Speak", width="stretch")

        fam_key = f"{result['scan_id']}:{target_lang}"
        if generate_family:
            if not has_api_key():
                st.warning("Configure SARVAM_API_KEY to enable Mayura translation.")
            else:
                with st.spinner(f"Translating via Mayura & speaking via Bulbul ({target_lang})..."):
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
                                result["action_steps"][0] if result["action_steps"] else ""
                            )
                            spoken_source = f"{result['summary']} {first_step}".strip()
                            spoken_tr = ensure_language(
                                spoken_source,
                                target_lang,
                                result["language"],
                                force=True,
                            )
                            if spoken_tr.strip():
                                fam_audio = synthesize_speech(spoken_tr[:360], target_lang)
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

    # Copyable Alert & Download Report
    with st.expander("📤 Share Alert or Download Safety Report"):
        st.caption("Click the copy icon on the right to paste directly into WhatsApp/SMS:")
        st.code(result["alert_text"], language=None)
        st.download_button(
            label="⬇️ Download Safety Report (.txt)",
            data=result["alert_text"],
            file_name=f"kavachvoice_report_{result['scan_id']}.txt",
            mime="text/plain",
        )

# Session Comparison Table
if st.session_state["scan_history"]:
    with st.expander(f"📊 Session Scan History ({len(st.session_state['scan_history'])})"):
        st.dataframe(st.session_state["scan_history"], width="stretch", hide_index=True)

# Populate sidebar metrics AFTER scan_history updates so counts are always live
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