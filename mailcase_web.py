"""Serve the optional workbench on an exact IPv4 loopback address only."""
import argparse
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket

from mailcase import MAX_BYTES, InputError, analyze, format_text, report_dict

ROOT = Path(__file__).resolve().parent
ASSETS = {"/": ("workbench.html", "text/html; charset=utf-8"),
          "/workbench.css": ("workbench.css", "text/css; charset=utf-8"),
          "/workbench.js": ("workbench.js", "text/javascript; charset=utf-8")}
DEMOS = {"/demo/incomplete": ("fixtures/partial.eml", False), "/demo/plain": ("fixtures/plain.eml", False), "/demo/review": ("fixtures/needs-review.eml", False),
         "/demo/zip": ("zip-training.eml", False), "/demo/deep": ("fixtures/deep-review.eml", False), "/demo/list": ("list-forward.eml", False), "/demo/headers": ("fixtures/needs-review.eml", True)}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'")

class LocalServer(HTTPServer):
    request_queue_size = 5
    def __init__(self, port):
        super().__init__(("127.0.0.1", port), Handler)
        self.token = secrets.token_urlsafe(32)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.authority}"
    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(3)
        return conn, address

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Do not persist requests, filenames, headers, or bodies.

    def send_bytes(self, status, body, content_type):
        self.send_response(status)
        for k,v in [("Content-Type",content_type),("Content-Length",str(len(body))),
                    ("Cache-Control","no-store"),("Content-Security-Policy",CSP),
                    ("X-Content-Type-Options","nosniff"),("Referrer-Policy","no-referrer"),
                    ("X-Frame-Options","DENY"),("Connection","close")]:
            self.send_header(k,v)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def reply(self, code, data):
        self.send_bytes(code, json.dumps(data, ensure_ascii=True).encode(), "application/json")

    def boundary(self):
        expected = self.server.authority
        return (ipaddress.ip_address(self.client_address[0]).is_loopback
                and self.headers.get_all("Host", []) == [expected])

    def do_GET(self):
        if not self.boundary():
            return self.reply(403, {"error":"Rejected host."})
        if self.path == "/session":
            return self.reply(200, {"token":self.server.token})
        if self.path in ASSETS:
            name, kind = ASSETS[self.path]
            return self.send_bytes(200, (ROOT / name).read_bytes(), kind)
        return self.reply(404, {"error":"Not found."})

    def do_POST(self):
        origins = self.headers.get_all("Origin", [])
        tokens = self.headers.get_all("X-Mailcase-Token", [])
        if (not self.boundary() or origins != [self.server.origin] or len(tokens) != 1
                or not hmac.compare_digest(tokens[0].encode(), self.server.token.encode())):
            return self.reply(403, {"error":"Rejected request origin or session."})
        if self.path not in {*DEMOS, "/analyze", "/headers"}:
            return self.reply(404, {"error":"Not found."})
        relay_options = self.headers.get_all("X-Mailcase-Relay-Hints", [])
        if relay_options not in ([], ["1"]):
            return self.reply(400, {"error":"Invalid relay hint option."})
        if self.headers.get_all("Transfer-Encoding"):
            return self.reply(400, {"error":"Transfer-Encoding is not supported."})
        if self.headers.get_all("Content-Type", []) != ["application/octet-stream"]:
            return self.reply(415, {"error":"Expected a raw byte stream."})
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
            return self.reply(411, {"error":"A single valid Content-Length is required."})
        length = int(lengths[0])
        if length > MAX_BYTES:
            return self.reply(413, {"error":"Input exceeds 2 MiB."})
        if self.path in DEMOS:
            if length:
                return self.reply(400, {"error":"Demo requests must not contain an upload."})
            file, only_headers = DEMOS[self.path]
            raw = (ROOT / file).read_bytes()
        else:
            try:
                raw = self.rfile.read(length)
            except socket.timeout:
                return self.reply(408, {"error":"Timed out reading the upload."})
            if len(raw) != length:
                return self.reply(400, {"error":"Incomplete upload."})
            only_headers = self.path == "/headers"
        try:
            report = analyze(raw, headers_only=only_headers, show_relays=bool(relay_options))
        except InputError as exc:
            return self.reply(400, {"error":str(exc)})
        return self.reply(200, {"report":report_dict(report), "text":format_text(report)})

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8774)
    args = parser.parse_args()
    with LocalServer(args.port) as server:
        print(f"Mailcase Triage: {server.origin}", flush=True)
        server.serve_forever()

if __name__ == "__main__":
    main()
