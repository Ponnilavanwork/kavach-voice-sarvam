import re
from typing import Any, Dict, List, Optional

URL_PATTERN = re.compile(
    r"(?:https?://[^\s<>'\"]+|www\.[^\s<>'\"]+|"
    r"\b(?:[a-z0-9-]+\.)+(?:com|in|net|org|xyz|top|click|loan|vip|shop|"
    r"info|online|site|ly|co|me|cc|tk|ml|ga|apk)(?:/[^\s<>'\"]*)?)",
    re.IGNORECASE,
)
APK_PATTERN = re.compile(r"\b[\w-]+\.apk\b", re.IGNORECASE)
PHONE_PATTERN = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
UPI_PATTERN = re.compile(
    r"\b[a-zA-Z0-9.\-_]{2,}@(?:upi|ybl|oksbi|okhdfcbank|okaxis|okicici|paytm|ibl|axl|apl)\b",
    re.IGNORECASE,
)
AMOUNT_PATTERN = re.compile(r"(?:₹|Rs\.?|INR)\s*[\d,]+(?:\.\d{1,2})?", re.IGNORECASE)
IP_URL_PATTERN = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}\b", re.IGNORECASE)

URL_SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "goo.gl",
    "tiny.cc",
)
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".loan", ".vip", ".shop", ".tk", ".ml", ".ga")
OFFICIAL_DOMAINS = (".gov.in", ".nic.in", "cybercrime.gov.in")

RULES: List[Dict[str, Any]] = [
    {
        "category": "Remote Access / Malware",
        "weight": 40,
        "label": "Mentions remote-access app or risky APK install",
        "terms": ("anydesk", "teamviewer", "rustdesk", "quicksupport", "screen share", ".apk"),
    },
    {
        "category": "Credential / OTP Theft",
        "weight": 35,
        "label": "Requests OTP, PIN, CVV, or banking credentials",
        "terms": (
            "otp",
            "upi pin",
            "atm pin",
            "cvv",
            "share password",
            "enter your pin",
            "ஓடிபி",
            "ओटीपी",
        ),
    },
    {
        "category": "Payment / QR Trap",
        "weight": 30,
        "label": "Uses refund/cashback/QR lure to trigger outgoing payment",
        "terms": (
            "scan this qr",
            "scan qr",
            "cashback is pending",
            "receive the refund",
            "receive refund",
            "lottery",
            "prize money",
            "double your money",
            "part-time job",
            "telegram task",
        ),
    },
    {
        "category": "Authority Impersonation",
        "weight": 30,
        "label": "Impersonates police, CBI, customs, TRAI, or cyber crime agency",
        "terms": (
            "cyber crime police",
            "digital arrest",
            "mumbai police",
            "cbi",
            "ed notice",
            "trai",
            "customs",
            "arrest warrant",
            "illegal items",
            "money laundering",
            "parcel with illegal",
            "கைது",
            "गिरफ्तार",
        ),
    },
    {
        "category": "Account / Utility Threat",
        "weight": 30,
        "label": "Threatens account block, KYC expiry, or utility disconnection",
        "terms": (
            "kyc is expired",
            "kyc expired",
            "update kyc",
            "account will be blocked",
            "account blocked",
            "account suspended",
            "sim will be blocked",
            "electricity",
            "power will be disconnected",
            "bill was not updated",
            "verify account",
            "கேஒய்சி",
            "केवाईसी",
        ),
    },
    {
        "category": "Pressure & Urgency",
        "weight": 15,
        "label": "Creates panic/urgency to stop verification",
        "terms": (
            "immediately",
            "urgent",
            "in 2 hours",
            "within 2 hours",
            "tonight",
            "today itself",
            "last warning",
            "or you will be arrested",
            "video call",
            "don't tell anyone",
            "do not tell anyone",
        ),
    },
]


def extract_iocs(text: str) -> Dict[str, List[str]]:
    """Extracts URLs, APKs, phone numbers, UPI IDs, and currency amounts."""
    raw_urls = URL_PATTERN.findall(text)
    urls = list(dict.fromkeys(raw_urls))
    apks = list(dict.fromkeys(APK_PATTERN.findall(text)))
    phones = list(dict.fromkeys(p.strip() for p in PHONE_PATTERN.findall(text)))
    upi_ids = list(dict.fromkeys(UPI_PATTERN.findall(text)))
    amounts = list(dict.fromkeys(a.strip() for a in AMOUNT_PATTERN.findall(text)))

    suspicious_links: List[str] = []
    for url in urls:
        lower = url.lower()
        if any(dom in lower for dom in OFFICIAL_DOMAINS):
            continue
        if (
            any(short in lower for short in URL_SHORTENERS)
            or any(tld in lower for tld in SUSPICIOUS_TLDS)
            or lower.endswith(".apk")
            or bool(IP_URL_PATTERN.search(lower))
        ):
            suspicious_links.append(url)

    for apk in apks:
        if apk not in suspicious_links:
            suspicious_links.append(apk)

    return {
        "urls": urls,
        "suspicious_links": suspicious_links,
        "phones": phones,
        "upi_ids": upi_ids,
        "amounts": amounts,
    }


def run_forensic_scan(text: str) -> Dict[str, Any]:
    """Deterministic cyber-safety pre-scanner producing a 0-100 score and IoCs."""
    cleaned = (text or "").strip()
    if not cleaned:
        return {
            "forensic_score": 0,
            "heuristic_level": "SAFE",
            "signals": [],
            "categories": [],
            "iocs": extract_iocs(""),
        }

    lower = cleaned.lower()
    iocs = extract_iocs(cleaned)
    score = 0
    signals: List[str] = []
    categories: List[str] = []

    for rule in RULES:
        matched_terms = [term for term in rule["terms"] if term in lower]
        if matched_terms:
            score += rule["weight"]
            categories.append(rule["category"])
            signals.append(f"{rule['label']} (matched: {', '.join(matched_terms[:3])})")

    if iocs["suspicious_links"]:
        score += 30
        if "Suspicious Link / APK" not in categories:
            categories.append("Suspicious Link / APK")
        signals.append(
            f"Suspicious link/file detected: {', '.join(iocs['suspicious_links'][:3])}"
        )

    # Extra boost when a random 10-digit phone number appears alongside threat/urgency words
    if iocs["phones"] and score >= 15:
        score += 20
        signals.append(f"Unverified phone number paired with threat: {', '.join(iocs['phones'][:2])}")

    # Extra boost when authority impersonation combines with panic/urgency (Digital Arrest pattern)
    if "Authority Impersonation" in categories and "Pressure & Urgency" in categories:
        score += 25
        signals.append(
            "Authority impersonation paired with urgency/video-call pressure (Digital Arrest pattern)."
        )

    # Extra boost if QR/refund lure explicitly combines with UPI PIN
    if "qr" in lower and ("upi pin" in lower or "pin" in lower):
        score += 20
        signals.append("Classic collect-request trap: entering a UPI PIN always sends money, never receives it.")

    # Extra boost if IP literal URL appears
    if IP_URL_PATTERN.search(cleaned):
        score += 20
        signals.append("Uses a raw IP address URL instead of an official bank/agency domain.")

    forensic_score = min(100, score)
    if forensic_score >= 65:
        heuristic_level = "HIGH"
    elif forensic_score >= 30:
        heuristic_level = "MEDIUM"
    else:
        heuristic_level = "SAFE"

    return {
        "forensic_score": forensic_score,
        "heuristic_level": heuristic_level,
        "signals": signals,
        "categories": categories,
        "iocs": iocs,
    }


def merge_verdicts(
    forensic: Dict[str, Any], llm_result: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    """Combines deterministic forensic score with Sarvam 105B verdict safely."""
    f_score = int(forensic.get("forensic_score", 0))
    f_level = str(forensic.get("heuristic_level", "SAFE")).upper()

    if not llm_result:
        return {
            "final_level": f_level,
            "combined_score": f_score,
            "override_applied": False,
        }

    llm_level = str(llm_result.get("risk_level", "MEDIUM")).upper()
    if llm_level not in {"HIGH", "MEDIUM", "SAFE"}:
        llm_level = "MEDIUM"

    llm_base = {"SAFE": 8, "MEDIUM": 55, "HIGH": 88}[llm_level]
    combined = round(0.45 * f_score + 0.55 * llm_base)
    override_applied = False

    # Guardrail: never let an LLM call an obvious high-risk IoC message "SAFE"
    if f_score >= 70 and llm_level == "SAFE":
        final_level = "HIGH"
        combined = max(combined, f_score)
        override_applied = True
    elif f_score >= 40 and llm_level == "SAFE":
        final_level = "MEDIUM"
        combined = max(combined, 45)
        override_applied = True
    elif llm_level == "HIGH" or combined >= 65:
        final_level = "HIGH"
        combined = max(combined, 70 if llm_level == "HIGH" else combined)
    elif llm_level == "MEDIUM" or combined >= 35:
        final_level = "MEDIUM"
    else:
        final_level = "SAFE"

    return {
        "final_level": final_level,
        "combined_score": min(100, max(0, combined)),
        "override_applied": override_applied,
    }


def build_family_alert_text(
    scam_type: str,
    final_level: str,
    combined_score: int,
    summary: str,
    action_steps: List[str],
    iocs: Dict[str, List[str]],
) -> str:
    """Formats a ready-to-share WhatsApp/SMS warning card."""
    lines = [
        f"KavachVoice Safety Alert [{final_level} | Risk Score: {combined_score}/100]",
        f"Type: {scam_type}",
        "",
        f"Summary: {summary}",
    ]
    if action_steps:
        lines.append("")
        lines.append("What to do:")
        for idx, step in enumerate(action_steps[:4], start=1):
            lines.append(f"{idx}. {step}")

    if iocs.get("suspicious_links") or iocs.get("phones"):
        lines.append("")
        lines.append("Extracted Indicators:")
        if iocs.get("suspicious_links"):
            lines.append(f"- Suspicious links/files: {', '.join(iocs['suspicious_links'][:3])}")
        if iocs.get("phones"):
            lines.append(f"- Numbers: {', '.join(iocs['phones'][:3])}")

    if final_level in {"HIGH", "MEDIUM"}:
        lines.append("")
        lines.append("Emergency India Cyber Crime Help: Call 1930 | https://cybercrime.gov.in")
    return "\n".join(lines)