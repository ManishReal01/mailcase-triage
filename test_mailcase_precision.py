"""Offline regression cases. All domains and payloads are fictional or inert."""
import json
from email.message import EmailMessage
from pathlib import Path
import unittest
from unittest.mock import patch

from mailcase import analyze, report_dict, format_text, MAX_LINKS

ROOT = Path(__file__).resolve().parent


def html_message(body):
    return (b"From: a@example.test\nContent-Type: text/html; charset=utf-8\n\n"
            + body.encode())


class PrecisionTests(unittest.TestCase):
    def analyze_fixture(self):
        return analyze((ROOT / "fixtures/deep-review.eml").read_bytes())

    def test_new_fixture_links_form_and_redaction(self):
        report = self.analyze_fixture()
        self.assertEqual({x["code"] for x in report.signals},
                         {"html_password_form", "visible_link_host_differs"})
        self.assertEqual(report.inspected_http_links, 1)
        self.assertEqual(report.link_examples, [{
            "target_host": "evidence[.]example[.]test",
            "label_host": "notices[.]example[.]test",
        }])
        self.assertEqual(report.coverage["relative_html_links_not_resolved"], 1)
        self.assertEqual(report.coverage["link_candidates"], 2)
        self.assertEqual(report.sender_host, "relay[.]example[.]test")
        self.assertEqual(report.return_path_host, "bounce[.]example[.]test")
        self.assertIn("Return-Path differs", format_text(report))
        out = json.dumps(report_dict(report)) + format_text(report)
        for private in ("PRIVATE-FIXTURE", "PRIVATE-FORM", "redaction-demo",
                        "/training", "training.invalid", "Subject:", "/no-verified-base"):
            self.assertNotIn(private, out)

    def test_no_false_flag_on_routine_return_path_or_local_anchor(self):
        report = analyze(b"From: a@example.test\nReturn-Path: <bounce@mailer.test>\n"
                         b"Content-Type: text/html\n\n<a href='#info'>read more</a><a href=''>self</a>")
        self.assertEqual(report.return_path_host, "mailer[.]test")
        self.assertEqual(report.outcome, "No tested indicators found")

    def test_empty_or_ambiguous_return_path_is_not_exported(self):
        for header in ("<>", "<a@example.test>, <b@example.test>", "<a@example.test>\nReturn-Path: <b@example.test>"):
            with self.subTest(header=header):
                self.assertIsNone(analyze(f"From: a@example.test\nReturn-Path: {header}\n\n".encode()).return_path_host)

    def test_dormant_template_and_input_outside_form_are_not_flags(self):
        report = analyze(html_message('<template><form><input type="password"></form></template>'
                                      '<input type="password"><form><input type="text"></form>'))
        self.assertFalse(report.signals)
        self.assertEqual(report.outcome, "No tested indicators found")

    def test_relative_links_in_different_mime_parts_share_budget(self):
        m = EmailMessage()
        m['From'] = 'a@example.test'
        m.set_type('multipart/alternative')
        for count in (MAX_LINKS - 1, 10):
            p = EmailMessage()
            p.set_content('<a href="/relative">relative</a>' * count, subtype="html")
            m.attach(p)
        report = analyze(m.as_bytes())
        self.assertEqual(report.coverage["link_candidates"], MAX_LINKS)
        self.assertEqual(report.coverage["relative_html_links_not_resolved"], MAX_LINKS)
        self.assertIn("Link limit reached", format_text(report))

    def test_bad_absolute_link_is_reported_as_uninspected(self):
        report = analyze(html_message('<a href="https://safe.test:99999/x">Broken target</a>'))
        self.assertEqual(report.inspected_http_links, 0)
        self.assertEqual(report.coverage["rejected_http_candidates"], 1)
        self.assertIn("Review incomplete", report.outcome)

    def test_headers_only_is_explicit_and_cannot_flag_body(self):
        report = analyze((ROOT / "fixtures/deep-review.eml").read_bytes(), headers_only=True)
        self.assertEqual(report.coverage["body_and_attachments"], "not scanned")
        self.assertEqual(report.coverage["text_bytes_checked"], 0)
        self.assertFalse(report.signals)

    def test_embedded_message_not_walked(self):
        outer = EmailMessage()
        outer['From'] = 'a@example.test'
        outer.set_content('Training email')
        inner = EmailMessage()
        inner['From'] = 'inner@private.test'
        inner.set_content('https://hidden.example.test/')
        outer.add_attachment(inner)
        report = analyze(outer.as_bytes())
        self.assertEqual(report.attachment_count, 1)
        self.assertEqual(report.coverage["embedded_or_encrypted_parts_skipped"], 1)
        self.assertEqual(report.inspected_http_links, 0)
        self.assertNotIn("hidden", json.dumps(report_dict(report)))
        self.assertIn("Review incomplete", report.outcome)

    def test_encrypted_part_and_unknown_part_are_distinct_blind_spots(self):
        encrypted = (b"From: a@example.test\nContent-Type: application/pkcs7-mime; "
                     b"smime-type=enveloped-data\n\nhttps://unopened.example.test/")
        other = b"From: a@example.test\nContent-Type: application/x-unknown\n\nInert"
        a = analyze(encrypted)
        b = analyze(other)
        self.assertEqual(a.coverage["embedded_or_encrypted_parts_skipped"], 1)
        self.assertEqual(b.coverage["unclassified_parts_skipped"], 1)
        self.assertEqual(a.inspected_http_links, 0)
        self.assertIn("Review incomplete", a.outcome)
        self.assertIn("Review incomplete", b.outcome)

    def test_specific_mime_mismatch_but_not_generic_type(self):
        msg = EmailMessage()
        msg["From"] = "a@example.test"
        msg.set_content("Fictional attachment")
        msg.add_attachment(b"%PDF-1.7 inert", maintype="image", subtype="png", filename="fixture")
        report = analyze(msg.as_bytes())
        self.assertEqual([x["code"] for x in report.signals], ["attachment_mime_signature_differs"])
        msg.get_payload()[-1].replace_header("Content-Type", "application/octet-stream")
        self.assertFalse(analyze(msg.as_bytes()).signals)


    def test_html_parser_failure_is_reported_as_partial(self):
        with patch("mailcase.Anchors.feed", side_effect=AssertionError):
            report = analyze(html_message("<p>Fictional message</p>"))
        self.assertIn("Review incomplete", report.outcome)
        self.assertIn("HTML markup could not be parsed", format_text(report))
