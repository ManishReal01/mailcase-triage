"""Keep the front-door instructions, evidence files and entry points in sync."""
import http.client
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
import unittest
from urllib.parse import unquote, urlsplit

from mailcase_web import LocalServer

ROOT = Path(__file__).resolve().parent

class ReleaseTests(unittest.TestCase):
    def test_public_docs_reference_existing_files(self):
        for doc in sorted((*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"))):
            for link in re.findall(r"\]\(([^)\s]+)\)", doc.read_text(encoding="utf-8")):
                url = urlsplit(link)
                if not url.scheme and not url.netloc and url.path:
                    with self.subTest(doc=doc.name, link=link):
                        target = (doc.parent / unquote(url.path)).resolve()
                        self.assertTrue(target.is_relative_to(ROOT) and target.exists())

    def test_live_screenshots_are_present(self):
        walkthrough = (ROOT / "WALKTHROUGH.md").read_text(encoding="utf-8")
        for name in ("evidence-headers.png", "evidence-list.png", "evidence-routine.png", "evidence-zip.png"):
            with self.subTest(name=name):
                self.assertIn(f"]({name})", walkthrough)
                with (ROOT / name).open("rb") as picture:
                    self.assertEqual(picture.read(8), bytes.fromhex("89504e470d0a1a0a"))

    def test_partial_demo_cli_and_workbench_agree(self):
        fixture = ROOT / "fixtures" / "partial.eml"
        cli = subprocess.run([sys.executable, str(ROOT / "mailcase.py"), str(fixture), "--json"],
                             capture_output=True, text=True, check=True)
        with LocalServer(0) as server:
            runner = threading.Thread(target=server.serve_forever, daemon=True)
            runner.start()
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=4)
            try:
                conn.request("POST", "/demo/incomplete", b"", {"Origin": server.origin,
                             "X-Mailcase-Token":server.token, "Content-Type":"application/octet-stream"})
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                report = json.loads(response.read())["report"]
                self.assertEqual(report, json.loads(cli.stdout))
                self.assertEqual(report["signals"], [])
                self.assertEqual(report["coverage"]["unclassified_parts_skipped"], 1)
                self.assertEqual(report["outcome"], "Review incomplete — see warnings")
            finally:
                conn.close()
                server.shutdown()
                runner.join(timeout=5)

    def test_deep_review_button_route_and_redacted_response(self):
        with LocalServer(0) as server:
            runner = threading.Thread(target=server.serve_forever, daemon=True)
            runner.start()
            try:
                with_connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=4)
                try:
                    with_connection.request("GET", "/")
                    self.assertIn(b'data-demo="deep"', with_connection.getresponse().read())
                    with_connection.request("POST", "/demo/deep", b"", {
                        "Origin": server.origin, "X-Mailcase-Token": server.token,
                        "Content-Type": "application/octet-stream",
                    })
                    response = with_connection.getresponse()
                    self.assertEqual(response.status, 200)
                    data = response.read()
                    report = json.loads(data)["report"]
                    self.assertEqual(report["outcome"], "Review suggested")
                    self.assertEqual(report["coverage"]["relative_html_links_not_resolved"], 1)
                    self.assertNotIn(b"PRIVATE-FORM", data)
                finally:
                    with_connection.close()
            finally:
                server.shutdown()
                runner.join(timeout=5)

    def test_cli_and_local_http_export_the_same_report(self):
        with LocalServer(0) as server:
            runner = threading.Thread(target=server.serve_forever, daemon=True)
            runner.start()
            try:
                for route, name, header_only in [
                    ("/analyze", "zip-training.eml", False),
                    ("/analyze", "fixtures/deep-review.eml", False),
                    ("/headers", "list-forward.eml", True),
                ]:
                    with self.subTest(route=route):
                        file = ROOT / name
                        command = [sys.executable, str(ROOT / "mailcase.py"), str(file), "--json"]
                        if header_only:
                            command.append("--headers-only")
                        cli = json.loads(subprocess.check_output(command, timeout=8))
                        with_connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=4)
                        try:
                            with_connection.request("POST", route, file.read_bytes(), {
                                "Origin": server.origin, "X-Mailcase-Token": server.token,
                                "Content-Type": "application/octet-stream",
                            })
                            response = with_connection.getresponse()
                            self.assertEqual(response.status, 200)
                            self.assertEqual(cli["schema_version"], 1)
                            self.assertEqual(cli, json.loads(response.read())["report"])
                        finally:
                            with_connection.close()
            finally:
                server.shutdown()
                runner.join(timeout=5)

if __name__ == "__main__":
    unittest.main()
