"""Local, offline indicators for a single .eml message."""
import argparse
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

MAX_BYTES = 2 * 1024 * 1024
MAX_PARTS = 64
MAX_DEPTH = 12
MAX_TEXT_PART = 96 * 1024
MAX_TEXT_TOTAL = 256 * 1024
MAX_LINKS = 100
MAX_EXAMPLES = 24
URI = re.compile(r"""(?i)\bhttps?://[^\s<>"']+""")
LABEL = re.compile(r"(?i)^(?:https?://|www\.)")
CONTROL = re.compile(r"[\x00-\x20\x7f-\x9f]")
DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
ATTACH_TYPES = {"exe", "scr", "com", "lnk", "js", "vbs", "bat", "cmd", "ps1",
                "hta", "iso", "img", "html", "htm", "xlsm", "docm", "one"}

class InputError(ValueError):
    pass

def normalize_host(host):
    if not host:
        return None
    host = host.rstrip(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    return host if len(host) <= 253 and all(DNS_LABEL.fullmatch(x) for x in host.split(".")) else None

def http_info(value):
    # urllib deliberately does not validate URLs. Reject control characters and
    # ambiguous separators before it can normalize them. Never resolve a host.
    if len(value) > 2048 or CONTROL.search(value) or "\\" in value:
        return None
    try:
        u = urlsplit(value)
        if u.scheme.casefold() not in {"http", "https"} or not u.netloc or "%" in u.netloc:
            return None
        _ = u.port
        h = normalize_host(u.hostname)
        if not h:
            return None
        return h, u.username is not None or u.password is not None
    except (ValueError, UnicodeError):
        return None

def defang(host):
    return host.replace(".", "[.]").replace(":", "[:]") if host else None

def literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

class Anchors(HTMLParser):
    def __init__(self, budget):
        super().__init__(convert_charrefs=True)
        self.items = []
        self.active = None
        self.ignored = 0
        self.budget = budget
        self.truncated = False

    def finish(self):
        if self.active:
            href, label = self.active
            if len(self.items) < self.budget:
                self.items.append((href, label))
            else:
                self.truncated = True
        self.active = None

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "template"}:
            self.ignored += 1
        if tag == "a" and not self.ignored:
            self.finish()
            href = next((v for k, v in attrs if k == "href"), None)
            if href is not None:
                self.active = (href, "")

    def handle_endtag(self, tag):
        if tag in {"script", "style", "template"}:
            self.ignored = max(0, self.ignored - 1)
        if tag == "a" and not self.ignored:
            self.finish()

    def handle_data(self, data):
        if self.active and not self.ignored:
            h, t = self.active
            self.active = h, (t + data)[:4096]

@dataclass
class Report:
    outcome: str = ""
    from_host: str | None = None
    reply_to_host: str | None = None
    authentication: str = "Not independently verified."
    attachment_count: int = 0
    inspected_http_links: int = 0
    signals: list = field(default_factory=list)
    link_examples: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

def address_domain(msg, name):
    headers = msg.get_all(name, [])
    if len(headers) != 1:
        return None
    try:
        header = headers[0]
        records = header.addresses
        if header.defects or len(records) != 1 or not records[0].username:
            return None
        return normalize_host(records[0].domain)
    except (AttributeError, ValueError, UnicodeError, IndexError):
        return None

def analyze(raw):
    if len(raw) > MAX_BYTES:
        raise InputError("Input exceeds the 2 MiB limit.")
    if not raw:
        raise InputError("Input is empty.")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        result = Report()
        cues, warnings = set(), set()
        def cue(code, explanation):
            if code not in cues:
                cues.add(code)
                result.signals.append({"code": code, "explanation": explanation})
        sender = address_domain(msg, "From")
        reply = address_domain(msg, "Reply-To")
        result.from_host, result.reply_to_host = defang(sender), defang(reply)
        if not sender:
            warnings.add("Missing, ambiguous or invalid From header.")
        if msg.get_all("Reply-To", []) and not reply:
            warnings.add("Ambiguous or invalid Reply-To header.")
        if sender and reply and sender != reply:
            cue("reply_host_differs", "From and Reply-To use different exact hosts; legitimate services may do this.")
        if msg.get_all("Authentication-Results", []):
            result.authentication = "Header present. Claims are untrusted without a known receiving mail system."
        elif msg.get_all("Received-SPF", []) or msg.get_all("DKIM-Signature", []):
            result.authentication = "Authentication-related fields present. No verification was performed."

        budget = MAX_TEXT_TOTAL
        candidates = []
        checked = 0
        stack = [(msg, 0)]
        while stack:
            part, depth = stack.pop()
            checked += 1
            if checked > MAX_PARTS:
                warnings.add("MIME part limit reached; review is partial.")
                break
            if depth > MAX_DEPTH:
                warnings.add("MIME nesting limit reached; review is partial.")
                continue
            if part.defects:
                warnings.add("Malformed MIME or message structure encountered.")
            filename = part.get_filename()
            if part.get_content_disposition() == "attachment" or filename or part.get_content_maintype() == "message":
                result.attachment_count += 1
                suffix = filename.rsplit(".", 1)[-1].strip().casefold() if filename and "." in filename else None
                if suffix in ATTACH_TYPES:
                    cue("active_attachment_type", "Filename metadata suggests an active-content attachment type; payload not inspected.")
                continue
            kind = part.get_content_type()
            if part.is_multipart():
                stack.extend((child, depth + 1) for child in reversed(list(part.iter_parts())))
                continue
            if kind not in {"text/plain", "text/html"}:
                continue
            if budget < 1 or len(candidates) >= MAX_LINKS:
                warnings.add("Text or link limit reached; review is partial.")
                continue
            payload = part.get_payload(decode=True) or b""
            if part.defects:
                warnings.add("Malformed MIME or message structure encountered.")
            cap = min(budget, MAX_TEXT_PART)
            if len(payload) > cap:
                warnings.add("Decoded text limit reached; review is partial.")
            payload = payload[:cap]
            budget -= len(payload)
            try:
                body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            except (LookupError, UnicodeError):
                warnings.add("Unknown text encoding; decoded as UTF-8.")
                body = payload.decode("utf-8", errors="replace")
            if "\ufffd" in body:
                warnings.add("Some body text could not be decoded cleanly.")
            remaining = MAX_LINKS - len(candidates)
            if kind == "text/html":
                parser = Anchors(remaining)
                parser.feed(body)
                parser.close()
                parser.finish()
                candidates.extend(parser.items)
                if parser.truncated:
                    warnings.add("Link limit reached; review is partial.")
            else:
                for i, match in enumerate(URI.finditer(body)):
                    if i >= remaining:
                        warnings.add("Link limit reached; review is partial.")
                        break
                    candidates.append((match[0].rstrip(".,;!)]}"), ""))

        shown = set()
        for href, label in candidates:
            if not href or not re.match(r"(?i)^\s*https?:", href):
                continue
            destination = http_info(href)
            if not destination:
                warnings.add("An HTTP(S) link could not be parsed unambiguously.")
                continue
            result.inspected_http_links += 1
            host, has_userinfo = destination
            shown_host = None
            label = label.strip()
            if LABEL.match(label) and not re.search(r"\s", label):
                labeled = http_info("https://" + label if label.lower().startswith("www.") else label)
                shown_host = labeled[0] if labeled else None
            if shown_host and shown_host != host:
                cue("visible_link_host_differs", "A URL-like link label shows a different exact host from its target.")
            if has_userinfo:
                cue("link_userinfo_present", "A link contains user-information before the destination host; that data was redacted.")
            if literal(host):
                cue("link_uses_ip", "A link targets a literal IP address instead of a DNS name.")
            if any(x.startswith("xn--") for x in host.split(".")):
                cue("link_has_idn", "A link host uses an encoded internationalized name. This can be legitimate.")
            pair = defang(host), defang(shown_host)
            if pair not in shown and len(result.link_examples) < MAX_EXAMPLES:
                shown.add(pair)
                result.link_examples.append({"target_host": pair[0], "label_host": pair[1]})
        result.warnings = sorted(warnings)
        if result.signals:
            result.outcome = "Review suggested"
        elif result.warnings:
            result.outcome = "Review incomplete — see warnings"
        else:
            result.outcome = "No tested indicators found"
        return result
    except (ValueError, UnicodeError, RecursionError, IndexError, TypeError) as exc:
        raise InputError("Message could not be parsed within the supported format.") from exc

def format_text(r):
    lines = [f"PHISHLENS | {r.outcome}", "Local heuristics only. This is not a phishing verdict.",
             f"From host: {r.from_host or 'unavailable'} | Reply-To host: {r.reply_to_host or 'not available'}",
             f"HTTP(S) links inspected: {r.inspected_http_links} | Attachments (metadata only): {r.attachment_count}",
             f"Authentication: {r.authentication}"]
    for s in r.signals:
        lines.append(f"- {s['code']}: {s['explanation']}")
    for w in r.warnings:
        lines.append(f"! {w}")
    for l in r.link_examples:
        lines.append(f"  Link host: {l['target_host']}" + (f" | Label host: {l['label_host']}" if l["label_host"] else ""))
    return "\n".join(lines)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eml", type=Path, help="A local .eml file")
    parser.add_argument("--json", action="store_true", help="Print sanitized JSON")
    args = parser.parse_args(argv)
    try:
        if not args.eml.is_file():
            raise InputError("Choose a regular local .eml file.")
        with args.eml.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        report = analyze(data)
    except OSError:
        print("Input could not be read.", file=sys.stderr)
        return 2
    except InputError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(asdict(report), indent=2) if args.json else format_text(report))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
