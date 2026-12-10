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

    def test_cli_and_local_http_export_the_same_report(self):
        with LocalServer(0) as server:
            runner = threading.Thread(target=server.serve_forever, daemon=True)
            runner.start()
            try:
                for route, name, header_only in [
                    ("/analyze", "zip-training.eml", False),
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
