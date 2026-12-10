"""Defensive regression tests using only fictional inputs and inert bytes."""
from dataclasses import asdict
from email.message import EmailMessage
import json
from pathlib import Path
import unittest

from mailcase import analyze, format_text
from mailcase_headers import summarize_authentication
from mailcase import defang, normalize_host

ROOT = Path(__file__).resolve().parent

class EvidenceTests(unittest.TestCase):
    def test_mailing_list_is_context_not_a_verdict(self):
        report = analyze((ROOT / "list-forward.eml").read_bytes())
        self.assertEqual({s["code"] for s in report.signals}, {"reply_host_differs"})
        self.assertEqual(report.outcome, "Review suggested")
        for text in ("Mailing-list headers", "ARC fields", "Mixed SPF", "Mixed DMARC"):
            self.assertIn(text, format_text(report))
        self.assertEqual(report.relay_ips, [])

    def test_quoted_values_and_comments_not_claims_or_exported(self):
        raw = (b"From: user@example.test\nAuthentication-Results: mx.example.test (notes); "
               b'spf=pass (note; dmarc=pass) smtp.mailfrom="private; dmarc=pass"; '
               b"dkim=fail header.i=private@example.test\n\nBody")
        report = analyze(raw)
        self.assertEqual(report.authentication_claims, [{
            "reported_by":"mx[.]example[.]test", "claims":{"spf":["pass"], "dkim":["fail"]},
        }])
        self.assertNotIn("private", json.dumps(asdict(report)))
        self.assertFalse(report.signals)

    def test_fields_without_supported_auth_are_not_verified(self):
        report = analyze(b"From: a@example.test\nAuthentication-Results: mx.example.test; none\n\nBody")
        self.assertEqual(report.authentication_claims[0]["claims"], {})
        self.assertIn("untrusted", report.authentication)

    def test_parser_bounds_and_malformed_fields(self):
        fields = ["mx.example.test; spf=pass"] * 13 + ["oversized.example.test;" + " " * 5000]
        obs, skipped = summarize_authentication(fields, normalize_host, defang)
        self.assertEqual((len(obs), skipped), (12, 2))
        self.assertEqual(summarize_authentication(["mx.example.test; spf=pass (unclosed"], normalize_host, defang), ([], 1))

    def test_duplicate_identity_headers_show_uncertainty(self):
        report = analyze(b"From: a@example.test\nFrom: b@example.test\nMessage-ID: <a@example.test>\n"
                         b"Message-ID: <b@example.test>\n\nBody", headers_only=True)
        self.assertIsNone(report.from_host)
        self.assertIn("Multiple From", format_text(report))
        self.assertIn("Multiple Message-ID", format_text(report))
        self.assertIn("NOT inspected", format_text(report))

    def test_attachment_prefix_mismatch(self):
        msg = EmailMessage()
        msg["From"] = "test@example.test"
        msg.set_content("Fictional fixture")
        msg.add_attachment(b"%PDF-1.7\nFictional stub", maintype="application", subtype="octet-stream", filename="sample.png")
        msg.add_attachment(b"%PDF-1.7\nFictional stub", maintype="application", subtype="octet-stream", filename="sample.pdf")
        report = analyze(msg.as_bytes())
        self.assertEqual([a["recognized_signature"] for a in report.attachments], ["pdf", "pdf"])
        self.assertEqual([s["code"] for s in report.signals], ["attachment_signature_differs"])
        self.assertNotIn("sample.png", json.dumps(asdict(report)))

if __name__ == "__main__":
    unittest.main()
