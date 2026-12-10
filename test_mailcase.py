import io
import hashlib
from zipfile import ZipFile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from mailcase import MAX_BYTES, analyze, format_text, http_info, InputError, main

FIX = Path(__file__).with_name("fixtures")

def flags(report):
    return {s["code"] for s in report.signals}

def inline(body, mime="text/plain", headers=""):
    return (f"From: test@example.test\nContent-Type: {mime}; charset=utf-8\n{headers}\n{body}\n").encode()

class MailcaseTests(unittest.TestCase):
    def test_plain(self):
        r = analyze((FIX / "plain.eml").read_bytes())
        self.assertEqual(r.outcome, "No tested indicators found")
        self.assertEqual(r.inspected_http_links, 1)

    def test_review_fixture(self):
        r = analyze((FIX / "needs-review.eml").read_bytes())
        self.assertEqual(r.outcome, "Review suggested")
        self.assertEqual(flags(r), {"reply_host_differs", "visible_link_host_differs", "active_attachment_type"})
        self.assertEqual(r.attachment_count, 1)

    def test_forged_auth_does_not_clear_signal(self):
        r = analyze(inline("https://192.0.2.5/demo", headers="Authentication-Results: fake.invalid; dmarc=pass\n"))
        self.assertIn("untrusted", r.authentication)
        self.assertIn("link_uses_ip", flags(r))

    def test_metadata_privacy(self):
        r = analyze(inline("https://someone:HIDDEN@example.test/private?value=SECRET#secret", headers="Subject: Top secret\n"))
        out = format_text(r)
        for sensitive in ("Top secret", "someone", "HIDDEN", "/private", "SECRET", "test@"):
            self.assertNotIn(sensitive, out)
        self.assertIn("link_userinfo_present", flags(r))

    def test_exact_host_and_normalization(self):
        ev = '<a href="https://files.example.test/x">https://EXAMPLE.test./a</a>'
        self.assertIn("visible_link_host_differs", flags(analyze(inline(ev, "text/html"))))
        ev = '<a href="https://EXAMPLE.test./x">https://example.test/a</a>'
        self.assertNotIn("visible_link_host_differs", flags(analyze(inline(ev, "text/html"))))

    def test_idn_and_ipv6(self):
        self.assertIn("link_has_idn", flags(analyze(inline("https://bücher.invalid/a"))))
        self.assertEqual(http_info("https://[2001:db8::4]/"), ("2001:db8::4", False))

    def test_ambiguous_urls_are_rejected(self):
        for url in ("https://example.test:99999/a", "https://[broken/a",
                    "https://example.test\\@example.invalid/a", "https://example.test\n/a",
                    "https://exam%70le.test/a", "http:/missing-host"):
            with self.subTest(url=url):
                self.assertIsNone(http_info(url))
        r = analyze(inline('<a href="https://[broken/a">Open</a>', "text/html"))
        self.assertEqual(r.outcome, "Review incomplete — see warnings")

    def test_generic_label_not_compared(self):
        self.assertFalse(flags(analyze(inline('<a href="https://example.test">Click here</a>', "text/html"))))

    def test_remote_tag_and_script_ignored(self):
        e = '<script>https://example.invalid</script><img src="https://example.invalid/remote">'
        self.assertEqual(analyze(inline(e, "text/html")).inspected_http_links, 0)

    def test_nested_message_and_filename_are_not_disclosed(self):
        outer = EmailMessage()
        outer["From"] = "outer@example.test"
        outer.set_content("Fictional fixture")
        nested = EmailMessage()
        nested["From"] = "inner@example.invalid"
        nested.set_content("https://hidden-attachment.invalid/internal")
        outer.add_attachment(nested, filename="private-name.eml")
        r = analyze(outer.as_bytes())
        self.assertEqual(r.attachment_count, 1)
        self.assertEqual(r.inspected_http_links, 0)
        self.assertNotIn("private-name", format_text(r))

    def test_duplicate_from_is_not_trusted(self):
        r = analyze(inline("hello", headers="From: extra@example.invalid\n"))
        self.assertIsNone(r.from_host)
        self.assertEqual(r.outcome, "Review incomplete — see warnings")

    def test_malformed_multipart_has_warning(self):
        data = b'From: a@example.test\nContent-Type: multipart/mixed; boundary=never\n\ntext'
        self.assertTrue(analyze(data).warnings)

    def test_size_and_link_bounds(self):
        with self.assertRaises(InputError):
            analyze(b"x" * (MAX_BYTES + 1))
        r = analyze(inline(" ".join(f"https://h{i}.example.test/x" for i in range(150))))
        self.assertEqual(r.inspected_http_links, 100)
        self.assertLessEqual(len(r.link_examples), 24)
        self.assertTrue(r.warnings)

    def test_no_network(self):
        with patch("socket.socket", side_effect=AssertionError("network")), patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            self.assertEqual(analyze((FIX / "needs-review.eml").read_bytes()).outcome, "Review suggested")

    def test_cli_contract(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([str(FIX / "plain.eml"), "--json"]), 0)
        self.assertIn('"outcome":', out.getvalue())
        with tempfile.TemporaryDirectory() as folder:
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main([folder]), 2)


    def test_headers_only_ignores_body_and_attachments(self):
        r = analyze((FIX / "needs-review.eml").read_bytes(), headers_only=True)
        self.assertEqual(r.mode, "headers")
        self.assertEqual(r.attachment_count, 0)
        self.assertEqual(r.inspected_http_links, 0)
        self.assertEqual(r.header_inventory["Authentication-Results"], 1)

    def test_hashes_attachment_without_exposing_filename(self):
        part = EmailMessage()
        part["From"] = "a@example.test"
        part.set_content("Synthetic")
        data = b"Fictional bytes, not executable."
        part.add_attachment(data, maintype="application", subtype="octet-stream", filename="private.pdf.js")
        r = analyze(part.as_bytes())
        self.assertEqual(r.attachments[0]["size_bytes"], len(data))
        self.assertEqual(r.attachments[0]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertIn("misleading_double_extension", flags(r))
        self.assertNotIn("private.pdf", format_text(r))
        self.assertEqual(r.lookup_links, [])
        self.assertIn(r.attachments[0]["sha256"], analyze(part.as_bytes(), lookup_links=True).lookup_links[0])

    def test_zip_metadata_no_member_open(self):
        tmp = io.BytesIO()
        with ZipFile(tmp, "w") as z:
            z.writestr("redacted.pdf.js", b"Fictional non-executable data")
            z.writestr("nested.zip", b"Not a real archive")
        part = EmailMessage()
        part["From"] = "a@example.test"
        part.set_content("Synthetic")
        part.add_attachment(tmp.getvalue(), maintype="application", subtype="zip", filename="sample.zip")
        with patch("zipfile.ZipFile.open", side_effect=AssertionError("read ZIP member")), patch("zipfile.ZipFile.extract", side_effect=AssertionError("extract")):
            r = analyze(part.as_bytes())
        self.assertEqual(r.attachments[0]["zip"]["members_checked"], 2)
        self.assertEqual(r.attachments[0]["zip"]["active_type_members"], 1)
        self.assertEqual(r.attachments[0]["zip"]["nested_archives"], 1)
        self.assertNotIn("redacted.pdf", format_text(r))

    def test_encrypted_zip_flag_only(self):
        tmp = io.BytesIO()
        with ZipFile(tmp, "w") as z:
            z.writestr("synthetic.txt", b"Only a metadata fixture")
        data = bytearray(tmp.getvalue())
        c = data.index(b"PK\x01\x02")
        data[c+8] |= 1  # Simulate the encrypted flag in ZIP metadata; data is not actually encrypted.
        part = EmailMessage()
        part["From"] = "a@example.test"
        part.set_content("Synthetic")
        part.add_attachment(bytes(data), maintype="application", subtype="zip", filename="sample.zip")
        self.assertIn("zip_encrypted_members", flags(analyze(part.as_bytes())))

    def test_brand_exact_boundary_and_relays_opt_in(self):
        rules = (("example bank", "example.test"),)
        def sample(host):
            return (f"From: Example Bank <demo@{host}>\nReceived: from relay ([192.0.2.8]); Thu, 10 Dec 2026 10:30:00 +0000\n\nSynthetic.").encode()
        self.assertNotIn("configured_brand_host_differs", flags(analyze(sample("mail.example.test"), brands=rules)))
        self.assertIn("configured_brand_host_differs", flags(analyze(sample("notexample.test"), brands=rules)))
        self.assertFalse(analyze(sample("example.test")).relay_ips)
        r = analyze(sample("example.test"), show_relays=True, lookup_links=True)
        self.assertEqual(r.relay_ips, ["192[.]0[.]2[.]8"])
        self.assertFalse(r.lookup_links)

if __name__ == "__main__":
    unittest.main()
