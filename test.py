import unittest

from services.forensics import (
    build_family_alert_text,
    extract_iocs,
    merge_verdicts,
    run_forensic_scan,
)
from services.sarvam_pipeline import extract_json_object


class TestKavachForensics(unittest.TestCase):
    def test_kyc_phishing_high_risk(self):
        msg = "Your bank KYC is expired! Click bit.ly/kyc-now or your account will be blocked in 2 hours."
        res = run_forensic_scan(msg)
        self.assertEqual(res["heuristic_level"], "HIGH")
        self.assertGreaterEqual(res["forensic_score"], 65)
        self.assertIn("bit.ly/kyc-now", res["iocs"]["suspicious_links"])

    def test_upi_refund_qr_scam_high_risk(self):
        msg = (
            "Dear customer, Rs. 4,500 cashback is pending. "
            "Scan this QR code and enter your UPI PIN to receive the refund."
        )
        res = run_forensic_scan(msg)
        self.assertEqual(res["heuristic_level"], "HIGH")
        self.assertIn("Rs. 4,500", res["iocs"]["amounts"])

    def test_digital_arrest_high_risk(self):
        msg = (
            "This is Mumbai Cyber Crime Police. A parcel with illegal items is linked to your Aadhaar. "
            "Join this video call immediately or you will be arrested."
        )
        res = run_forensic_scan(msg)
        self.assertEqual(res["heuristic_level"], "HIGH")

    def test_power_cut_threat_extracts_phone(self):
        msg = (
            "URGENT: Your electricity power will be disconnected tonight at 9:30 PM "
            "because your previous month bill was not updated. Call officer at 9876543210 immediately."
        )
        res = run_forensic_scan(msg)
        self.assertEqual(res["heuristic_level"], "HIGH")
        self.assertIn("9876543210", res["iocs"]["phones"])

    def test_safe_bank_debit_alert_no_false_positive(self):
        msg = (
            "Your A/c XX4321 is debited for INR 500.00 on 26-Dec-26 at Swiggy. "
            "Available balance is INR 12,450.00. If not done by you, call your bank's official "
            "toll-free number printed on the back of your card."
        )
        res = run_forensic_scan(msg)
        self.assertEqual(res["heuristic_level"], "SAFE")
        self.assertEqual(res["forensic_score"], 0)

    def test_apk_and_ip_url_detected(self):
        msg = "Download SBI_Update.apk from [http://198.51.100.12/kyc.apk](http://198.51.100.12/kyc.apk) to verify account."
        iocs = extract_iocs(msg)
        self.assertTrue(len(iocs["suspicious_links"]) >= 1)
        res = run_forensic_scan(msg)
        self.assertEqual(res["heuristic_level"], "HIGH")

    def test_hybrid_guardrail_overrides_false_safe_llm(self):
        forensic = run_forensic_scan(
            "Download SBI_Update.apk from [http://198.51.100.12/kyc.apk](http://198.51.100.12/kyc.apk) to verify account."
        )
        merged = merge_verdicts(forensic, {"risk_level": "SAFE"})
        self.assertTrue(merged["override_applied"])
        self.assertEqual(merged["final_level"], "HIGH")

    def test_empty_input_safe(self):
        res = run_forensic_scan("   ")
        self.assertEqual(res["forensic_score"], 0)
        self.assertEqual(res["heuristic_level"], "SAFE")

    def test_build_family_alert_contains_helpline(self):
        text = build_family_alert_text(
            scam_type="KYC Phishing",
            final_level="HIGH",
            combined_score=85,
            summary="Fake link attempting to steal bank details.",
            action_steps=["Do not click the link."],
            iocs={"suspicious_links": ["bit.ly/kyc-now"], "phones": []},
        )
        self.assertIn("1930", text)
        self.assertIn("bit.ly/kyc-now", text)


class TestJsonExtraction(unittest.TestCase):
    def test_markdown_fenced_json(self):
        raw = '```json\n{"risk_level": "HIGH", "summary": "Scam"}\n```'
        parsed = extract_json_object(raw)
        self.assertEqual(parsed["risk_level"], "HIGH")

    def test_prose_wrapped_json(self):
        raw = 'Here is the analysis:\n{"risk_level": "SAFE", "summary": "OK"}\nHope this helps.'
        parsed = extract_json_object(raw)
        self.assertEqual(parsed["risk_level"], "SAFE")

    def test_invalid_json_returns_none(self):
        self.assertIsNone(extract_json_object("No structured data here."))


if __name__ == "__main__":
    unittest.main()