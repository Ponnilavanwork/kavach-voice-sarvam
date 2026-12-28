import io
import unittest
import zipfile
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from services.extended_pipeline import (
    DICTATE_LANG_OVERRIDES,
    dictate_incident_report,
    format_complaint_text,
    parse_document_with_doc_ai,
    run_token_factory_consensus,
)


class TestDay4Extensions(unittest.TestCase):
    def test_odia_dictate_language_override(self):
        self.assertEqual(DICTATE_LANG_OVERRIDES["Odia"], "or-IN")

    def test_format_complaint_text_structured(self):
        draft = format_complaint_text(
            {
                "incident_type": "KYC phishing",
                "amount_lost_inr": "15000",
                "incident_datetime": "28 Dec 2026, 09:10 AM",
                "suspect_contact": "bit.ly/kyc-now",
                "complaint_summary": "Clicked fake KYC link and lost INR 15000.",
                "recommended_actions": "Call 1930 immediately.",
            },
            "I lost 15000 rupees to a fake KYC link.",
        )
        self.assertIn("KYC phishing", draft)
        self.assertIn("15000", draft)
        self.assertIn("1930", draft)
        self.assertIn("cybercrime.gov.in", draft)

    def test_format_complaint_text_fallback(self):
        draft = format_complaint_text(None, "Received a fake police call.")
        self.assertIn("Received a fake police call.", draft)
        self.assertIn("cybercrime.gov.in", draft)

    @patch("services.extended_pipeline._get_client")
    def test_token_factory_consensus_agree(self, mock_get_client):
        fake_resp = SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content='{"risk_level": "HIGH", "reason": "Urgent phishing link detected."}'
                    )
                )
            ]
        )
        fake_client = MagicMock()
        fake_client.chat.completions_v2.return_value = fake_resp
        mock_get_client.return_value = fake_client

        res = run_token_factory_consensus("KYC expired! bit.ly/x", "HIGH")
        self.assertEqual(res["risk_level"], "HIGH")
        self.assertTrue(res["agrees_with_primary"])
        self.assertTrue(res["parse_ok"])
        self.assertEqual(res["model"], "glm5.3-flash")

    @patch("services.extended_pipeline._get_client")
    def test_token_factory_consensus_split_verdict(self, mock_get_client):
        fake_resp = SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content='{"risk_level": "SAFE", "reason": "No link or threat."}'
                    )
                )
            ]
        )
        fake_client = MagicMock()
        fake_client.chat.completions_v2.return_value = fake_resp
        mock_get_client.return_value = fake_client

        res = run_token_factory_consensus("Sample text", "HIGH")
        self.assertEqual(res["risk_level"], "SAFE")
        self.assertFalse(res["agrees_with_primary"])
        self.assertTrue(res["parse_ok"])

    @patch("services.extended_pipeline._get_client")
    def test_token_factory_consensus_invalid_json_flags_parse_ok_false(
        self, mock_get_client
    ):
        fake_resp = SimpleNamespace(
            choices=[
                SimpleNamespace(message=SimpleNamespace(content="not valid json"))
            ]
        )
        fake_client = MagicMock()
        fake_client.chat.completions_v2.return_value = fake_resp
        mock_get_client.return_value = fake_client

        res = run_token_factory_consensus("Sample text", "MEDIUM")
        self.assertEqual(res["risk_level"], "MEDIUM")
        self.assertFalse(res["parse_ok"])
        self.assertFalse(res["agrees_with_primary"])

    @patch("services.extended_pipeline._get_client")
    def test_dictate_incident_report_odia_uses_or_in(self, mock_get_client):
        fake_resp = MagicMock()
        fake_resp.model_dump.return_value = {
            "model": "dictate-v1-test",
            "transcript": "um fake kyc link lost 5000",
            "text": "I lost 5000 to a fake KYC link.",
            "degraded": None,
            "output": {
                "text": (
                    '{"incident_type": "KYC phishing", "amount_lost_inr": "5000", '
                    '"incident_datetime": null, "suspect_contact": null, '
                    '"complaint_summary": "Victim lost INR 5000 via fake KYC link.", '
                    '"recommended_actions": "Call 1930."}'
                )
            },
        }
        fake_client = MagicMock()
        fake_client.dictate.transcribe.return_value = fake_resp
        mock_get_client.return_value = fake_client

        res = dictate_incident_report(b"RIFFtest", language_name="Odia")
        _, kwargs = fake_client.dictate.transcribe.call_args
        self.assertEqual(kwargs["language_code"], "or-IN")
        self.assertEqual(res["structured"]["amount_lost_inr"], "5000")
        self.assertIn("5000", res["draft_text"])

    @patch("services.extended_pipeline.urllib.request.urlopen")
    @patch("services.extended_pipeline._get_client")
    def test_parse_document_with_doc_ai_zip_case_insensitive_status(
        self, mock_get_client, mock_urlopen
    ):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "page_1.md", "# Electricity Disconnection Notice\nCall 9876543210"
            )
        zip_bytes = buf.getvalue()

        fake_client = MagicMock()
        fake_client.doc_ai.parse.return_value = SimpleNamespace(job_id="job-123")
        fake_client.doc_ai.get_status.return_value = SimpleNamespace(
            status="COMPLETED"
        )
        fake_client.doc_ai.get_download_url.return_value = SimpleNamespace(
            download_url="https://example.com/result.zip"
        )
        mock_get_client.return_value = fake_client

        mock_resp = MagicMock()
        mock_resp.read.return_value = zip_bytes
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        res = parse_document_with_doc_ai(b"%PDF-1.4", "notice.pdf")
        self.assertEqual(res["status"], "completed")
        self.assertIn("9876543210", res["markdown"])


if __name__ == "__main__":
    unittest.main()