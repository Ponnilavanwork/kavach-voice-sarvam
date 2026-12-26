# 🛡️ KavachVoice — Multilingual Voice Cyber-Safety Shield

KavachVoice is a multilingual voice cyber-safety and scam detection app built for the **Sarvam Year-End Hackathon**. It helps users—especially elders and non-English speakers—spot phishing, UPI refund scams, and digital arrest calls, and hear calm, clear spoken warnings in their own language.

## 🔗 Quick Links
- **Live App:** https://kavach-voice-sarvam-whydbhasgviqhfnzgfupgc.streamlit.app
- **Demo Video:** https://youtu.be/EdHD_7RcPpA
- **GitHub Repo:** https://github.com/Ponnilavanwork/kavach-voice-sarvam

## ✨ Key Features
- **Voice & Text Input:** Speak a suspicious call/message query or paste SMS/WhatsApp text directly.
- **One-Click Scam Presets:** Test instantly with *KYC Phishing*, *UPI Refund Scam*, and *Digital Arrest Call*.
- **10 Indian Languages (+ English):** End-to-end multilingual analysis and spoken safety warnings.
- **Clear Risk Breakdown:** High/Medium/Low risk classification, explanation of red flags, and actionable next steps.

## 🧠 Sarvam AI Stack
- **Saaras (STT):** Converts spoken voice queries into text.
- **Sarvam 105B (LLM):** Analyzes suspicious messages/calls and generates risk level + safety steps.
- **Bulbul (TTS):** Delivers calm, empathetic spoken warnings in the user's chosen language.

## 🚀 Run Locally

### 1. Clone the repo
```bash
git clone https://github.com/Ponnilavanwork/kavach-voice-sarvam.git
cd kavach-voice-sarvam
```

### 2. Create a virtual environment & install dependencies
```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Add your environment variables
Create a `.env` file in the root folder:
```env
SARVAM_API_KEY=your_sarvam_api_key_here
SARVAM_TTS_MODEL=your_tts_model_name
```

### 4. Start the app
```bash
streamlit run app.py
```

## 📌 Hackathon Track
Built for the **Sarvam Year-End Hackathon** — empowering everyday digital safety across Indian languages.