import streamlit as st
from services.sarvam_pipeline import (
    LANGUAGE_MAP,
    analyze_scam,
    synthesize_speech,
    transcribe_audio,
)

st.set_page_config(
    page_title="KavachVoice | Cyber-Safety Shield",
    page_icon="🛡️",
    layout="centered",
)

st.title("🛡️ KavachVoice")
st.caption(
    "Multilingual voice cyber-safety shield powered by Saaras, Sarvam 105B, "
    "and Sarvam's latest TTS model."
)

language = st.selectbox("Choose your language", list(LANGUAGE_MAP.keys()))

PRESET_SCAMS = {
    "KYC Phishing": "Your bank KYC is expired! Click bit.ly/kyc-now or your account will be blocked in 2 hours.",
    "UPI Refund Scam": "Dear customer, Rs. 4,500 cashback is pending. Scan this QR code and enter your UPI PIN to receive the refund.",
    "Digital Arrest Call": "This is Mumbai Cyber Crime Police. A parcel with illegal items is linked to your Aadhaar. Join this video call immediately or you will be arrested.",
}

tab_voice, tab_text = st.tabs(["🎙️ Speak Your Query", "📝 Paste Message / Text"])

user_query = ""

with tab_voice:
    audio_data = st.audio_input("Tap to record the suspicious call or message details")
    if audio_data is not None:
        with st.spinner("Transcribing with Saaras..."):
            user_query = transcribe_audio(audio_data.getvalue(), language)
        st.info(f"**Transcript:** {user_query}")

with tab_text:
    st.markdown("**Quick test examples (click to fill):**")
    col1, col2, col3 = st.columns(3)
    if col1.button("KYC Phishing", use_container_width=True):
        st.session_state["scam_input"] = PRESET_SCAMS["KYC Phishing"]
    if col2.button("UPI Refund Scam", use_container_width=True):
        st.session_state["scam_input"] = PRESET_SCAMS["UPI Refund Scam"]
    if col3.button("Digital Arrest Call", use_container_width=True):
        st.session_state["scam_input"] = PRESET_SCAMS["Digital Arrest Call"]

    text_input = st.text_area(
        "Paste the suspicious SMS, WhatsApp message, or call scenario:",
        value=st.session_state.get("scam_input", ""),
        key="scam_input",
        placeholder="Example: Your KYC is expired! Click bit.ly/xyz or your bank account will be blocked in 2 hours.",
        height=120,
    )
    if text_input.strip():
        user_query = text_input.strip()

if st.button("🔍 Check for Scam", type="primary", use_container_width=True):
    if not user_query:
        st.warning("Please record a voice query or paste a message first.")
    else:
        with st.spinner("Analyzing scam patterns with Sarvam 105B..."):
            result = analyze_scam(user_query, language)

        risk = result.get("risk_level", "MEDIUM").upper()
        if risk == "HIGH":
            st.error("🚨 **Risk Level: HIGH — Likely a Scam**")
        elif risk == "SAFE":
            st.success("✅ **Risk Level: SAFE**")
        else:
            st.warning("⚠️ **Risk Level: MEDIUM — Proceed with Caution**")

        st.subheader("Why?")
        st.write(result.get("summary", ""))

        st.subheader("What to do next")
        for step in result.get("action_steps", []):
            st.markdown(f"- {step}")

        voice_script = result.get("voice_script", result.get("summary", ""))
        if voice_script:
            with st.spinner("Generating empathetic voice warning..."):
                try:
                    audio_bytes = synthesize_speech(voice_script, language)
                    st.subheader("🔊 Listen to the Safety Warning")
                    st.audio(audio_bytes, format="audio/wav", autoplay=True)
                except Exception as e:
                    st.warning(f"Could not generate audio playback: {e}")