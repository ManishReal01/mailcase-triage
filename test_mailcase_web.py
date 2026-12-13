import http.client
import json
import threading
import unittest
from pathlib import Path

from mailcase import MAX_BYTES
from mailcase_web import LocalServer
from make_training_zip import build

ROOT = Path(__file__).resolve().parent

class WorkbenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalServer(0)
        cls.worker = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.worker.join(timeout=5)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=6)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            r = conn.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            conn.close()

    def auth(self, **overrides):
        headers = {"Origin": self.server.origin, "X-Mailcase-Token": self.server.token,
                   "Content-Type": "application/octet-stream"}
        headers.update(overrides)
        return headers

    def test_ui_security_headers(self):
        status, headers, data = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Mailcase Triage", data)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertEqual(self.request("GET", "/public/private")[0], 404)

    def test_upload_exposes_finding_and_timeline_in_text_and_json(self):
        message = (ROOT / "list-forward.eml").read_bytes()
        status, _, raw = self.request("POST", "/analyze", message, self.auth())
        self.assertEqual(status, 200)
        payload = json.loads(raw)
        report = payload["report"]
        finding, = report["signals"]
        self.assertEqual(finding["observations"][0]["reply_to_host"], report["reply_to_host"])
        self.assertIn(finding["next_step"], payload["text"])
        self.assertIn(report["relay_timeline"][0]["utc"], payload["text"])
        self.assertFalse(report["relay_ips"])

    def test_host_rejected(self):
        self.assertEqual(self.request("GET", "/session", headers={"Host":"external.invalid"})[0], 403)

    def test_missing_and_foreign_origin_rejected(self):
        for origin in ("null", "https://external.invalid", None):
            with self.subTest(origin=origin):
                headers = self.auth(Origin=origin) if origin else self.auth()
                if origin is None:
                    headers.pop("Origin")
                self.assertEqual(self.request("POST","/demo/plain",b"",headers)[0], 403)

    def test_bad_token_rejected(self):
        self.assertEqual(self.request("POST","/demo/plain",b"",self.auth(**{"X-Mailcase-Token":"wrong"}))[0], 403)

    def test_bad_length_type_encoding_and_route(self):
        for path, override, status in [
            ("/analyze",{"Content-Length":str(MAX_BYTES+1)},413),
            ("/analyze",{"Content-Length":"invalid"},411),
            ("/analyze",{"Content-Type":"text/plain"},415),
            ("/analyze",{"Transfer-Encoding":"chunked"},400),
            ("/no-such-demo",{},404),
        ]:
            with self.subTest(path=path,override=override):
                self.assertEqual(self.request("POST",path,b"",self.auth(**override))[0], status)

    def test_sample_outcomes(self):
        for sample, expected in [("plain","No tested indicators found"),("review","Review suggested"),("zip","Review suggested")]:
            with self.subTest(sample=sample):
                code, _, raw = self.request("POST",f"/demo/{sample}",b"",self.auth())
                self.assertEqual(code,200)
                report = json.loads(raw)["report"]
                self.assertEqual(report["outcome"], expected)
                if sample == "zip":
                    self.assertEqual(report["attachments"][0]["zip"]["members_checked"],2)
                    self.assertEqual(report["attachments"][0]["zip"]["active_type_members"],1)

    def test_upload_and_headers_are_not_echoed(self):
        payload = b"From: sender@example.test\nSubject: PRIVATE_SUBJECT\n\nTest PRIVATE_BODY https://example.test/private-path\n"
        code, _, raw = self.request("POST","/analyze",payload,self.auth())
        self.assertEqual(code,200)
        for private in (b"PRIVATE_BODY",b"PRIVATE_SUBJECT",b"/private-path",b"sender@"):
            self.assertNotIn(private,raw)
        code, _, raw = self.request("POST","/headers",payload,self.auth())
        report = json.loads(raw)["report"]
        self.assertEqual((code,report["mode"],report["inspected_http_links"],report["attachment_count"]),(200,"headers",0,0))

    def test_list_context_and_opt_in_relay_hints(self):
        endpoint = "/demo/list"
        code, _, data = self.request("POST", endpoint, b"", self.auth())
        self.assertEqual(code, 200)
        report = json.loads(data)["report"]
        self.assertEqual(report["relay_ips"], [])
        self.assertEqual(len(report["authentication_claims"]), 2)
        self.assertIn("Mailing-list headers", json.loads(data)["text"])
        code, _, data = self.request("POST", endpoint, b"", self.auth(**{"X-Mailcase-Relay-Hints":"1"}))
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(data)["report"]["relay_ips"], ["192[.]0[.]2[.]40"])
        self.assertEqual(self.request("POST", endpoint, b"", self.auth(**{"X-Mailcase-Relay-Hints":"yes"}))[0], 400)

    def test_exported_zip_fixture_is_reproducible(self):
        self.assertEqual((ROOT/"zip-training.eml").read_bytes(),build())

if __name__ == "__main__":
    unittest.main()
