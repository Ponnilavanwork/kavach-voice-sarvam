# KavachVoice 🛡️

A multilingual voice cyber-safety and scam shield powered by **Sarvam AI** that helps everyday users—especially parents and elders—spot digital scams in Tamil, Hindi, or English.

## Sarvam Products Integrated
- **Saaras (Speech-to-Text):** Transcribes spoken user queries in regional Indian languages.
- **Sarvam 105B (LLM):** Analyzes scam patterns, assigns a risk level, and generates simple safety steps.
- **Sarvam's latest TTS model:** Reads the safety verdict aloud in a calm, empathetic Indian voice.

## Local Setup
1. Install dependencies: `pip install streamlit sarvamai python-dotenv`
2. Add `SARVAM_API_KEY` and `SARVAM_TTS_MODEL` to your `.env` file.
3. Run the app: `streamlit run app.py`