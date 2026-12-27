# KavachVoice 🛡️

**Hybrid multilingual cyber-safety shield protecting Indian families and elders from digital scams across 11 languages.**

Built for the **Sarvam Year-End Hackathon** (Beta Testers track).

🔗 **Live App:** https://kavach-voice-sarvam-whydbhasgviqhfnzgfupgc.streamlit.app/  
🎬 **Day 3 Demo (`SAFE 4/100` + Sarvam Prism + Bengali Alert):** https://youtu.be/D-WKqLw-aT4  
🎬 **Day 2 Demo (`HIGH 82/100` KYC Phishing + Tamil Alert):** https://youtu.be/gltwvSvuNYQ  
💻 **Repository:** https://github.com/Ponnilavanwork/kavach-voice-sarvam

---

## Why KavachVoice?

Scam SMS and calls in India — KYC phishing, UPI QR refund traps, fake "Digital Arrest" police calls, and electricity disconnection threats — often arrive in English or mixed scripts while parents and elders feel safest responding in Tamil, Hindi, Bengali, Telugu, or other regional languages.

KavachVoice is **not a plain LLM wrapper**. It combines a **0 ms deterministic IoC forensic pre-scanner**, **calibrated risk triage via Sarvam Prism**, **structured reasoning from Sarvam 105B**, **hybrid safety guardrails**, and **calm, tag-free spoken warnings** with actionable **1930 / cybercrime.gov.in** reporting steps.

---

## Architecture

```mermaid
flowchart TD
    A[User Input: SMS / Text / Voice Query] --> B{Voice Audio?}
    B -- Yes --> C[Saaras STT<br/>saaras:v4]
    C --> D[0 ms IoC Forensic Pre-Scanner<br/>services/forensics.py]
    B -- No --> D
    D --> E[Optional Auto-Detect & Translate<br/>Mayura mayura:v1]
    E --> F[Calibrated Risk Triage<br/>Sarvam Prism sarvam-prism]
    F --> G[Deep Scam Analysis & Action Steps<br/>Sarvam 105B sarvam-105b]
    G --> H[Hybrid Guardrail Verdict Merger<br/>Prevents High-Risk False SAFE]
    H --> I[Native-Script Enforcement & Family Alerts<br/>Mayura mayura:v1]
    I --> J[Calm Spoken Warning<br/>Bulbul TTS bulbul:v4-pro]
    H --> K[1930 / cybercrime.gov.in Alert Card<br/>Copyable WhatsApp + .txt Report]