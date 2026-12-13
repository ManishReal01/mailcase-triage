"""Synthetic acceptance matrix. Run with python -m unittest -v test_review_matrix."""
from pathlib import Path
import json
import unittest

from mailcase import analyze, format_text, report_dict

ROOT = Path(__file__).resolve().parent
CLEAR = "No tested indicators found"
REVIEW = "Review suggested"
PARTIAL = "Review incomplete — see warnings"


class EvaluationMatrix(unittest.TestCase):
    def check(self, raw, outcome, *codes):
        report = analyze(raw)
        self.assertEqual(report.outcome, outcome)
        self.assertCountEqual([s["code"] for s in report.signals], codes)
        for signal in report.signals:
            self.assertTrue(signal["observations"][0])
            self.assertTrue(signal["next_step"])

    def test_routine(self):
        self.check((ROOT / "fixtures/plain.eml").read_bytes(), CLEAR)

    def test_benign_list_with_reply_difference(self):
        self.check((ROOT / "list-forward.eml").read_bytes(), REVIEW, "reply_host_differs")

    def test_benign_service_return_path(self):
        self.check(b"From: a@example.test\nReturn-Path: <b@mailer.test>\n\nRoutine", CLEAR)

    def test_training_link_and_form(self):
        self.check((ROOT / "fixtures/deep-review.eml").read_bytes(), REVIEW,
                   "html_password_form", "visible_link_host_differs")

    def test_training_archive(self):
        self.check((ROOT / "zip-training.eml").read_bytes(), REVIEW,
                   "reply_host_differs", "zip_active_type_members")

    def test_missing_sender(self):
        self.check(b"Subject: training\n\nInert", PARTIAL)

    def test_unknown_body(self):
        self.check(b"From: a@example.test\nContent-Type: application/x-training\n\nInert", PARTIAL)


class EvidenceTests(unittest.TestCase):
    def trace(self, dates):
        headers = "".join(f"Received: from private-relay.test for <secret@example.test>; {d}\n"
                          for d in dates)
        return analyze((headers + "From: sender@example.test\n\n").encode())

    def test_offsets_reverse_gap_and_negative(self):
        dates = ["10 Dec 2026 12:00:00 +0200", "10 Dec 2026 10:01:00 +0000",
                 "10 Dec 2026 11:00:00 -0000", "10 Dec 2026 09:58:00 +0000"]
        report = self.trace(dates)
        rows = report.relay_timeline
        self.assertEqual([r["header_position"] for r in rows], [4, 3, 2, 1])
        self.assertEqual([r["delta_seconds"] for r in rows], [None, None, None, -60])
        self.assertEqual(rows[-1]["utc"], "2026-12-10T10:00:00+00:00")
        self.assertIsNone(rows[1]["utc"])
        self.assertTrue(all(r["verified"] is False for r in rows))
        self.assertEqual(report.outcome, CLEAR)
        for secret in ("private-relay", "secret@", "sender@"):
            self.assertNotIn(secret, format_text(report) + json.dumps(report_dict(report)))

    def test_adjacent_delta_with_trailing_comment(self):
        earlier = "Sat, 12 Dec 2026 16:00:00 +0800"
        for comment in ("UTC", "private-relay; internal"):
            report = self.trace([f"Sat, 12 Dec 2026 08:05:00 +0000 ({comment})", earlier])
            first, second = report.relay_timeline
            self.assertEqual(first["utc"], "2026-12-12T08:00:00+00:00")
            self.assertEqual(second["utc"], "2026-12-12T08:05:00+00:00")
            self.assertEqual(second["delta_seconds"], 300)
            self.assertEqual(report.outcome, CLEAR)
            self.assertNotIn(f"({comment})", format_text(report) + json.dumps(report_dict(report)))

    def test_timezone_comment_cannot_supply_offset(self):
        for suffix in ("(UTC)", "-0000 (UTC)", "+0000 (open", "+0000 (a(b))",
                       "+0000 (" + "a" * 65 + ")"):
            report = self.trace(["Sat, 12 Dec 2026 08:05:00 " + suffix])
            self.assertIsNone(report.relay_timeline[0]["utc"])

    def test_oversized_invalid_missing_zone_and_cap(self):
        dates = ["10 Dec 2026 12:00:00 +0261", "10 Dec 2026 12:00:00",
                 "x" * 2049, "32 Dec 2026 00:00:00 +0000"] * 6
        report = self.trace(dates)
        self.assertEqual(len(report.relay_timeline), 20)
        self.assertTrue(all(r["utc"] is None for r in report.relay_timeline))
        self.assertIn("20 of 24", format_text(report))

    def test_attachment_mime_metadata_has_output_bound(self):
        raw = (b"From: training@example.test\nContent-Disposition: attachment; filename=demo.bin\n"
               b"Content-Type: application/" + b"a" * 1000 + b"\n\nInert")
        report = analyze(raw)
        self.assertEqual(report.attachments[0]["mime"], "application/octet-stream")
        self.assertNotIn("a" * 100, json.dumps(report_dict(report)))

    def test_observations_bound_and_privacy(self):
        body = " ".join(f"https://secret@host{i}.test/private?token=secret" for i in range(6))
        report = analyze(("From: a@example.test\n\n" + body).encode())
        signal, = report.signals
        self.assertEqual(signal["observations_seen"], 6)
        self.assertEqual([x["target_host"] for x in signal["observations"]],
                         [f"host{i}[.]test" for i in range(3)])
        for secret in ("secret", "/private", "token="):
            self.assertNotIn(secret, format_text(report) + json.dumps(report_dict(report)))
